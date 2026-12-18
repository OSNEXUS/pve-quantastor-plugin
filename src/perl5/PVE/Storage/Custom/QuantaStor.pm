package PVE::Storage::Custom::QuantaStor;

use strict;
use warnings;
use Carp qw(croak);
use Encode qw(encode_utf8);
use Fcntl qw(:flock);
use Sys::Hostname qw(hostname);

use base qw(PVE::Storage::Plugin);

use PVE::Storage::QuantaStor::APIClient;
use PVE::Storage::QuantaStor::ISCSIManager;
use PVE::Storage::QuantaStor::FCManager;
use PVE::Storage::QuantaStor::TaskAbort qw($TASK_ABORT);

# Bind syslog once at load. PVE::SafeSyslog is present on every PVE host,
# but absent in the unit-test environment; falling back to a no-op keeps
# the module loadable for `prove` without stubbing the module.
my $_syslog_fn = sub { };
if (eval { require PVE::SafeSyslog; 1 }) {
    $_syslog_fn = \&PVE::SafeSyslog::syslog;
}

our $VERSION = '1.2.1';

=head1 NAME

PVE::Storage::Custom::QuantaStor - Proxmox VE storage plugin for QuantaStor appliances

=head1 DESCRIPTION

Registers the storage type C<quantastor> with Proxmox VE via the custom plugin
interface.  All volume management is performed via the QuantaStor REST API;
iSCSI login/logout is handled via L<PVE::Storage::QuantaStor::ISCSIManager>,
Fibre Channel attach/detach via L<PVE::Storage::QuantaStor::FCManager>.

No PVE core files are modified by this plugin.  Install via the Debian package
or copy this file to C</usr/share/perl5/PVE/Storage/Custom/> and restart
pvedaemon.

=cut

# ---------------------------------------------------------------------------
# PVE Custom Plugin API version
# ---------------------------------------------------------------------------

=head2 api

Returns the PVE storage API version this plugin implements.

Reports the node's own storage API version (C<PVE::Storage::APIVER>, which
PVE defines before it calls C<api()>), clamped to 13..C<$MAX_API>. A PVE 9.1
node (13) and a PVE 9.2 node (16) both load the plugin without the "older
storage API" warning, and one package serves both. A node newer than
C<$MAX_API> still loads it, with that warning, until the newer API versions
are reviewed and C<$MAX_API> is raised.

=cut

my $MAX_API = 16;   # highest storage API reviewed and tested against

sub api {
    my $node = eval { PVE::Storage::APIVER() } // 13;
    return $node < 13 ? 13 : $node > $MAX_API ? $MAX_API : $node;
}

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

my $MAX_LUNS_PER_VM = 1024;
my $DEFAULT_API_PORT = 8153;
my $SNAP_SEP = '_';   # separator between volume name and snapshot name

# Retry budget for the clone/activate ACL race (see activate_volume).
# Package vars so tests can localize them to keep the suite fast.
our $ACL_ADD_ATTEMPTS   = 5;
our $ACL_ADD_RETRY_SECS = 3;

# Retry budget for a busy snapshot delete (err=493, see volume_snapshot_delete).
# 10 x 20s covers the ~3 minute window observed on appliances without the
# server-side fix. Package vars so tests can localize them.
our $SNAP_DELETE_ATTEMPTS   = 10;
our $SNAP_DELETE_RETRY_SECS = 20;

# Disk numbers alloc_image tries when an auto-picked name already exists
# (err=9, see alloc_image). Package var so tests can localize it.
our $ALLOC_NAME_ATTEMPTS = 5;

# activate_volume re-adds a listed ACL at most once per volume per node per
# COOLDOWN, and once per storage per node per STORAGE window, so a fault that
# refuses every volume cannot pause the target once per volume (see
# _acl_repair_allowed). Package vars so tests can localize them.
our $ACL_REPAIR_COOLDOWN_SECS = 600;
our $ACL_REPAIR_STORAGE_SECS  = 60;
our $ACL_REPAIR_STAMP_DIR     = '/run/pve-storage-quantastor';

# ---------------------------------------------------------------------------
# Password file helpers
# Password is stored in /etc/pve/priv/storage/<storeid>.pw (mode 0600),
# consistent with the CIFS and PBS plugin conventions.
# ---------------------------------------------------------------------------

sub _password_file {
    my ($storeid) = @_;
    die "QuantaStor: invalid storage id '$storeid'\n"
        unless defined $storeid && $storeid =~ /^([A-Za-z0-9][A-Za-z0-9_.\-]*)$/;
    return "/etc/pve/priv/storage/$1.pw";
}

sub _set_password {
    my ($storeid, $password) = @_;
    die "QuantaStor: password cannot contain newlines\n"
        if defined $password && $password =~ /[\r\n]/;
    mkdir '/etc/pve/priv/storage', 0700;
    my $raw = (defined $password && utf8::is_utf8($password))
        ? encode_utf8($password)
        : ($password // '');
    PVE::Tools::file_set_contents(_password_file($storeid), "$raw\n", 0600);
}

sub _get_password {
    my ($storeid) = @_;
    my $f = _password_file($storeid);
    return undef unless -f $f;
    my $pw = PVE::Tools::file_read_firstline($f);
    return $pw;
}

sub _delete_password {
    my ($storeid) = @_;
    my $f = _password_file($storeid);
    unlink $f if -f $f;
}

# ---------------------------------------------------------------------------
# Sensitive property lifecycle hooks
# ---------------------------------------------------------------------------

my %CLIENT_CACHE;

sub on_add_hook {
    my ($class, $storeid, $scfg, %sensitive) = @_;
    delete $CLIENT_CACHE{$storeid};
    _set_password($storeid, $sensitive{password}) if defined $sensitive{password};

    # Default shared=1. QuantaStor exports each volume as an iSCSI LUN that
    # every node with ACL access sees identically — the storage is shared by
    # nature, not local. Without this, PVE's QemuMigrate.pm scanner classifies
    # the volume as a "local disk" and bails with "storage type 'quantastor'
    # not supported" because 'quantastor' isn't in its hardcoded migratable
    # types regex (dir|btrfs|zfspool|lvmthin|lvm). Users can still override
    # by passing -shared 0 explicitly if they have a reason to.
    $scfg->{shared} = 1 unless exists $scfg->{shared};

    # Must return undef (or a hashref of auto-generated props). PVE wraps the
    # return value into the API response and validates it as an object —
    # returning the scalar 1 from the assignment above trips a schema check
    # with "config: type check ('object') failed".
    return undef;
}

sub on_update_hook {
    my ($class, $storeid, $scfg, %sensitive) = @_;
    # Note: on PVE 9.2 with api>=13 this is called by the base
    # on_update_hook_full with $scfg = $update (the changes only, not the
    # full config). Do NOT default shared here — we'd override an explicit
    # `pvesm set <id> -shared 0` made earlier. The on_add_hook default + the
    # `shared` field in options() are enough; existing storage entries
    # without `shared 1` should backfill via a one-time `pvesm set <id>
    # -shared 1` per the README.
    delete $CLIENT_CACHE{$storeid};
    return undef unless exists $sensitive{password};
    if (defined $sensitive{password}) {
        _set_password($storeid, $sensitive{password});
    } else {
        _delete_password($storeid);
    }
    return undef;
}

sub on_delete_hook {
    my ($class, $storeid, $scfg) = @_;
    delete $CLIENT_CACHE{$storeid};
    _delete_password($storeid);
}

# ---------------------------------------------------------------------------
# Plugin registration
# ---------------------------------------------------------------------------

=head2 type

Returns C<'quantastor'> — the storage type identifier shown in the PVE UI.

=cut

sub type { return 'quantastor' }

=head2 plugindata

Declares supported content types and marks C<password> as a sensitive
property so PVE stores it encrypted.

Supports C<images> (VM disks) and C<rootdir> (LXC container root filesystems).
Both live on the same QuantaStor iSCSI LUN as a raw block volume
(C<vm-E<lt>vmidE<gt>-disk-N>); for a container PVE lays an ext4 filesystem on
that block device and mounts it (the C<mkfs>/mount/C<resize2fs> live in
C<PVE::LXC>, not here). The default stays C<images>. This mirrors C<RBDPlugin>
(network block + rootdir). C<vztmpl> is intentionally unsupported: template
tarballs need a POSIX filesystem a raw LUN can't provide, so CT templates come
from C<local> (same as RBD).

=cut

sub plugindata {
    return {
        content              => [{ images => 1, rootdir => 1 }, { images => 1 }],  # [supported, default]
        'sensitive-properties' => { password => 1 },
    };
}

=head2 properties

Defines the QuantaStor-specific configuration fields that appear in the
storage editor UI and are stored in C</etc/pve/storage.cfg>.

=cut

sub properties {
    # Only declare properties that are NOT already registered by built-in PVE
    # plugins.  portal/blocksize/sparse are owned by ISCSIPlugin/ZFSPoolPlugin
    # and must not be re-declared.  Note: sparse IS honored by this plugin
    # (see alloc_image), but unlike ZFSPoolPlugin it defaults to ON.
    return {
        api_host => {
            description => 'QuantaStor appliance IP address or hostname',
            type        => 'string',
        },
        api_port => {
            description => 'QuantaStor REST API port (default 8153)',
            type        => 'integer',
            minimum     => 1,
            maximum     => 65535,
        },
        pool_id => {
            description => 'QuantaStor storage pool name or UUID',
            type        => 'string',
        },
        ssl_verify => {
            description => 'Verify QuantaStor SSL certificate (disable for self-signed certs)',
            type        => 'boolean',
        },
        multipath => {
            description => 'Log in on every portal QuantaStor advertises for a '
                . 'volume and use the DM-MPIO device (needs multipath-tools).',
            type        => 'boolean',
            default     => 0,
        },
        keep_acl => {
            description => "Keep this node's iSCSI volume access after logout. "
                . 'Ignored for Fibre Channel because a rescan discovers every LUN the node can access. '
                . 'Each access change reconfigures the whole SCSI target and pauses I/O for every client. '
                . 'Keeping access avoids this on repeated guest stops, migrations and backups.',
            type        => 'boolean',
            default     => 0,
        },
        volume_prefix => {
            description => 'Prefix for this storage\'s QuantaStor volume names, so '
                . 'several Proxmox clusters can share one pool (e.g. clusterA-).',
            type        => 'string',
            # QuantaStor names: alphanumeric first, then [A-Za-z0-9_.-], 128 max
            # (32 leaves room for the volume and snapshot suffix). Refused, so no
            # storage on the pool can list or collide with another's volumes: a
            # prefix starting like a PVE volume name, or containing 'vm-<n>-' etc.
            # (a shorter prefix would list it), or ending in 'template-' (its
            # names would match another storage's template snapshots).
            pattern     => '(?!(?:base|basevol|vm|subvol)-\d)(?!.*(?:base|basevol|vm|subvol)-\d+-)'
                . '(?!.*template-$)[A-Za-z0-9][A-Za-z0-9_.\-]*',
            maxLength   => 32,
        },
        transport => {
            description => "Host attach transport: 'iscsi' (default) or 'fc' "
                         . "(Fibre Channel)",
            type        => 'string',
            enum        => ['iscsi', 'fc'],
        },
    };
}

=head2 options

Declares which fields are required vs optional and which are fixed after creation.

=cut

sub options {
    return {
        api_host   => { fixed => 1 },
        username   => { fixed => 1 },
        password   => { optional => 1 },
        pool_id    => { fixed => 1 },
        portal     => { optional => 1 },
        api_port   => { optional => 1 },
        blocksize  => { optional => 1 },
        sparse     => { optional => 1 },
        ssl_verify => { optional => 1 },
        nodes      => { optional => 1 },
        disable    => { optional => 1 },
        content    => { optional => 1 },
        bwlimit    => { optional => 1 },
        shared     => { optional => 1 },   # see on_add_hook for default behavior
        multipath  => { optional => 1 },
        keep_acl   => { optional => 1 },
        # Changing it would orphan every existing volume.
        volume_prefix => { optional => 1, fixed => 1 },
        transport  => { optional => 1, fixed => 1 },
    };
}

# ---------------------------------------------------------------------------
# Volume naming
# ---------------------------------------------------------------------------

=head2 parse_volname($volname)

Parses a QuantaStor volume name into its PVE components.

Supports the standard ZFS naming convention shared with ZFSPlugin:

    vm-<vmid>-disk-<N>
    base-<vmid>-disk-<N>
    base-<vmid>-disk-<N>/vm-<vmid>-disk-<N>   (cloned from template)

Returns C<($vtype, $name, $vmid, $basename, $basevmid, $isBase, $format)>.

=cut

sub parse_volname {
    my ($class, $volname) = @_;

    if ($volname =~ m/^(((base|basevol)-(\d+)-\S+)\/)?((base|basevol|vm|subvol)-(\d+)-\S+)$/) {
        my $format  = ($6 eq 'subvol' || $6 eq 'basevol') ? 'subvol' : 'raw';
        my $is_base = ($6 eq 'base'   || $6 eq 'basevol') ? 1        : 0;
        return ('images', $5, $7, $2, $4, $is_base, $format);
    }

    die "unable to parse quantastor volume name '$volname'\n";
}

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

# Build a logger coderef matching APIClient/ISCSIManager's ($level, $msg)
# contract. Routes through PVE::SafeSyslog and prefixes each line with the
# plugin tag plus the storeid for easy journalctl filtering.
sub _logger {
    my ($storeid) = @_;
    return sub {
        my ($level, $msg) = @_;
        return if $level eq 'debug' && ($ENV{PVE_QUANTASTOR_DEBUG} // '') ne '1';
        $_syslog_fn->($level, "QuantaStor[$storeid]: $msg");
    };
}

# Build an APIClient from the storage config hash.
# Password is read from the private password file, not from scfg.
sub _client {
    my ($scfg, $storeid) = @_;

    my $password = _get_password($storeid) // $scfg->{password};
    if (!defined $password || $password eq '') {
        delete $CLIENT_CACHE{$storeid};
        # /etc/pve/priv/storage/ is pmxcfs (cluster-replicated), but if a
        # node ends up without the password file — pmxcfs sync hiccup,
        # manual cleanup, or storage was added before this node joined the
        # cluster — every API call would hit a misleading QuantaStor
        # "err=26 authentication check failed". Fail loudly with the actual
        # cause instead.
        my $node = hostname();
        my $pwfile = _password_file($storeid);
        die "QuantaStor: no password configured for storage '$storeid' on "
          . "node '$node'.\n"
          . "  Expected $pwfile to exist and be non-empty.\n"
          . "  Re-set the password via 'pvesm set $storeid -password <pw>' "
          . "or in the UI under storage edit.\n";
    }

    my %args = (
        host       => $scfg->{api_host},
        storeid    => $storeid,
        port       => $scfg->{api_port} // $DEFAULT_API_PORT,
        username   => $scfg->{username},
        password   => $password,
        ssl_verify => $scfg->{ssl_verify} // 0,
        pool_id    => $scfg->{pool_id},
    );


    # Re-read the private file: an in-place rotation on pmxcfs can preserve
    # both size and timestamps. Compare the actual configuration, not stat().
    my $entry = $CLIENT_CACHE{$storeid};
    if ($entry && $entry->{pid} == $$ && !grep {
        ($args{$_} // '') ne ($entry->{args}{$_} // '')
            || utf8::is_utf8($args{$_} // '') != utf8::is_utf8($entry->{args}{$_} // '')
    } keys %args) {
        return $entry->{client};
    }
    my $client = PVE::Storage::QuantaStor::APIClient->new(%args, logger => _logger($storeid));
    %CLIENT_CACHE = () if keys(%CLIENT_CACHE) >= 64;
    $CLIENT_CACHE{$storeid} = { pid => $$, args => \%args, client => $client };
    return $client;
}

# Build an ISCSIManager from the storage config hash.
my %iscsi_discovery;

sub _iscsi {
    my ($scfg, $storeid) = @_;
    my $portal = $scfg->{portal} // $scfg->{api_host};
    return PVE::Storage::QuantaStor::ISCSIManager->new(
        portal => $portal,
        _discovery => \%iscsi_discovery,
        logger => _logger($storeid),
    );
}

# Build an FCManager from the storage config hash.
sub _fc {
    my ($scfg, $storeid) = @_;
    return PVE::Storage::QuantaStor::FCManager->new(
        logger => _logger($storeid),
    );
}

sub _is_fc { my ($scfg) = @_; return ($scfg->{transport} // 'iscsi') eq 'fc' }

sub _keep_acl { my ($scfg) = @_; return $scfg->{keep_acl} && !_is_fc($scfg) }

# The transport that attaches volumes to this host. Both managers implement
# the same volume-keyed contract (see ISCSIManager "TRANSPORT CONTRACT"); the
# iSCSI multipath option stays in _login/_logout/path/volume_resize.
sub _transport {
    my ($scfg, $storeid) = @_;
    return _is_fc($scfg) ? _fc($scfg, $storeid) : _iscsi($scfg, $storeid);
}

# SCSI WWID of a volume: QuantaStor exposes NAA 6 "62000000" + deviceDescriptor
# on every path, so the multipath device can be named without a session.
sub _wwid {
    my ($vol) = @_;
    my $d = $vol->{deviceDescriptor};
    my $what = $vol->{name} // $vol->{id} // '?';
    die "QuantaStor: volume '$what' has no deviceDescriptor — cannot derive "
      . "its multipath WWID\n" unless defined $d && $d =~ /^([0-9a-fA-F]{24})$/;
    my $hex = $1;
    return '3' . lc("62000000$hex");
}

sub _has_wwid {
    my ($vol) = @_;
    my $d = $vol->{deviceDescriptor};
    return (defined $d && $d =~ /^[0-9a-fA-F]{24}$/) ? 1 : 0;
}

# Log in to a volume's target: every portal plus its dm map when multipath
# is on, else the single configured portal (caller waits for the device).
sub _login {
    my ($scfg, $t, $vol) = @_;
    # FC has no login: the LUN shows up on a SCSI rescan once the ACL is in.
    # Always multipathed: an HA pair's standby (ALUA) paths fail I/O, so the
    # single-path by-id link can land on a path that cannot be used.
    if (_is_fc($scfg)) {
        $t->attach($vol);
        my $wwid = $t->wwid($vol);
        die "QuantaStor: FC multipath map for '$vol->{name}' ($wwid) did not appear "
          . "after 30s — " . $t->missing_device_hint() . "\n"
            unless $t->add_map($wwid);
        return 1;
    }
    return $t->login($vol->{iqn}) unless $scfg->{multipath};

    $t->login_all($vol->{iqn});
    my $wwid = _wwid($vol);
    die "QuantaStor: multipath map for '$vol->{name}' ($wwid) did not appear "
      . "after 30s — check multipathd and /etc/multipath.conf\n"
        unless $t->add_map($wwid);
    return 1;
}

# Log out of a volume's target and wait for the sessions to go. The dm map is
# flushed first: a map left without paths queues I/O and can hang.
sub _logout {
    my ($scfg, $t, $vol) = @_;
    if (_is_fc($scfg)) {
        $t->detach($vol);
        return $t->wait_for_detached($vol);
    }
    if ($scfg->{multipath}) {
        $t->flush_map(_wwid($vol)) if _has_wwid($vol);
        $t->logout_all($vol->{iqn});
    } else {
        $t->logout($vol->{iqn});
    }
    return $t->wait_for_logout($vol->{iqn});
}

# Strip the 'qs-' prefix QuantaStor prepends to pool UUIDs in some contexts
# without mangling user-defined pool names that happen to start with 'qs-'.
sub _raw_pool_id {
    my ($pool_id) = @_;
    (my $raw = $pool_id) =~ s/^qs-(?=[0-9a-fA-F]{4,}(?:-[0-9a-fA-F]{4,}){3,4}$)//;
    return $raw;
}

# Build the QuantaStor snapshot volume name from a PVE volname + snap label.
sub _snap_vol_name {
    my ($vol_name, $snap) = @_;
    return "${vol_name}${SNAP_SEP}${snap}";
}

# The storage's volume_prefix ('' when unset); prepended to every QuantaStor name.
sub _prefix {
    my ($scfg) = @_;
    return $scfg->{volume_prefix} // '';
}

# QuantaStor volume name of a PVE volname (strips any base prefix, adds volume_prefix).
sub _qs_name {
    my ($class, $scfg, $volname) = @_;
    return _prefix($scfg) . ($class->parse_volname($volname))[1];
}

# ---------------------------------------------------------------------------
# Storage status
# ---------------------------------------------------------------------------

=head2 status($storeid, $scfg, $cache)

Returns C<($total_bytes, $free_bytes, $used_bytes, $active)> for the pool.

=cut

sub status {
    my ($class, $storeid, $scfg, $cache) = @_;

    my ($total, $free, $used, $active) = (0, 0, 0, 0);

    eval {
        # PVE passes the same cache from activate_storage during a status poll.
        my $pool = $cache ? delete $cache->{quantastor}{$storeid}{pool} : undef;
        $pool //= _client($scfg, $storeid)->pool_get(_raw_pool_id($scfg->{pool_id}));
        $total  = $pool->{size}      // 0;
        $free   = $pool->{freeSpace} // 0;
        $used   = $total - $free;
        $active = 1;
    };
    warn "QuantaStor status error for '$storeid': $@" if $@;

    return ($total, $free, $used, $active);
}

# ---------------------------------------------------------------------------
# Volume listing
# ---------------------------------------------------------------------------

=head2 list_volumes($storeid, $scfg, $vmid, $content_types)

Share one listing between C<images> and C<rootdir> in PVE's requested order.

=cut

sub list_volumes {
    my ($class, $storeid, $scfg, $vmid, $content_types) = @_;

    my $vmlist = PVE::Cluster::get_vmlist();
    my ($images, @res);
    for my $type (@$content_types) {
        next unless $type eq 'images' || $type eq 'rootdir';
        $images //= $class->list_images($storeid, $scfg, $vmid);
        for my $item (@$images) {
            # parse_volname always returns 'images', even for subvol/basevol.
            # Like the base plugin, only a registered LXC guest implies rootdir.
            my $guest = $vmlist->{ids}->{$item->{vmid}};
            my $content = ($guest && ($guest->{type} // '') eq 'lxc') ? 'rootdir' : 'images';
            push @res, { %$item, content => $content } if $content eq $type;
        }
    }
    return \@res;
}

=head2 list_images($storeid, $scfg, $vmid, $vollist, $cache)

Returns an arrayref of volume info hashrefs for volumes in the configured pool,
optionally filtered by C<$vmid> or an explicit C<$vollist>.

=cut

sub list_images {
    my ($class, $storeid, $scfg, $vmid, $vollist, $cache) = @_;

    my $client = _client($scfg, $storeid);

    # pool_id in storage.cfg may be a name or a UUID. storagePoolId on volumes
    # is always a UUID, so resolve once via pool_get before filtering.
    # Lookup and enum errors propagate: an unreadable listing returned as empty
    # makes find_free_diskname hand out names that are already taken.
    my $pool_uuid = $client->pool_uuid(_raw_pool_id($scfg->{pool_id}));
    my $prefix = _prefix($scfg);
    my ($all_vols, %wanted);
    if ($vollist) {
        for my $vid (@$vollist) {
            next unless $vid =~ /^\Q$storeid\E:(.+)$/;
            my $name = eval { ($class->parse_volname($1))[1] };
            $wanted{$name} //= $vid if defined $name;
        }
        return [] unless %wanted;

        # Ambiguous names are silently omitted. Handle extra rows here too so
        # even a genuinely absent disk costs at most one full listing.
        my @names = map { $prefix . $_ } sort keys %wanted;
        $all_vols = eval { $client->volume_enum(\@names, no_fallback => 1) };
        die $@ if $@ && $@ !~ /\AQuantaStor API call 'storageVolumeEnum' returned an unexpected volume/;
        my %found = map { ($_->{name} // '') => 1 }
            grep { lc($_->{storagePoolId} // '') eq lc($pool_uuid) && ($_->{isSnapshot} // '') ne '1' }
            @{ $all_vols // [] };
        $all_vols = undef if grep { !$found{$_} } @names;
    }
    $all_vols //= $client->volume_enum();
    my $res = [];

    for my $vol (@$all_vols) {
        # Only include volumes belonging to our pool (case-insensitive UUID match).
        next unless defined $vol->{storagePoolId}
            && lc($vol->{storagePoolId}) eq lc($pool_uuid);

        my $name = $vol->{name};

        # Skip snapshots — they appear as separate volumes in QuantaStor but
        # PVE manages them through the snapshot hooks, not list_images.
        next if $vol->{isSnapshot} && $vol->{isSnapshot} eq '1';

        # Another cluster's volumes on a shared pool carry a different prefix.
        next unless substr($name, 0, length $prefix) eq $prefix;
        $name = substr($name, length $prefix);

        # Only handle names that follow the PVE naming convention.
        next unless $name =~ m/^(base|basevol|vm|subvol)-(\d+)-/;
        my $owner = $2;

        my $volid = "$storeid:$name";

        if ($vollist) {
            next unless exists $wanted{$name};
            $volid = $wanted{$name};  # Preserve the base/child form for linked clones.
        } else {
            next if defined $vmid && $owner ne $vmid;
        }

        push @$res, {
            volid  => $volid,
            format => 'raw',
            size   => $vol->{size} // 0,
            vmid   => $owner,
            used   => 0,
        };
    }

    return $res;
}

# ---------------------------------------------------------------------------
# Volume path (called by PVE to get the block device for QEMU)
# ---------------------------------------------------------------------------

=head2 path($scfg, $volname, $storeid, $snapname)

Returns C<($device_path, $vmid, $vtype)>.

The device path is the stable C</dev/disk/by-path/> symlink for the iSCSI LUN.
With C<$snapname>, it is the path of that snapshot's own LUN.

=cut

sub path {
    my ($class, $scfg, $volname, $storeid, $snapname) = @_;

    my ($vtype, undef, $vmid) = $class->parse_volname($volname);
    my $name = _qs_name($class, $scfg, $volname);
    $name = _snap_vol_name($name, $snapname) if defined $snapname;

    # PVE's delete API handler calls path() BEFORE vdisk_free to look up
    # vtype/ownervm for permission checks. If the volume is already gone we
    # must not die here, or free_image's idempotent fast-path is unreachable.
    # Returning undef path is safe: PVE only uses $path here for backup-vtype
    # auxiliary cleanup, and our vtype is always 'images'.
    my $vol = _client($scfg, $storeid)->volume_for_path($name,
        need_iqn => !_is_fc($scfg), need_wwid => _is_fc($scfg) || $scfg->{multipath});
    return wantarray ? (undef, $vmid, $vtype) : undef unless $vol;

    # A volume can exist without a target identity yet (e.g. export not yet
    # provisioned). Return undef path rather than letting the transport croak
    # with a cryptic error — same contract as a missing vol.
    my $t = _transport($scfg, $storeid);
    return wantarray ? (undef, $vmid, $vtype) : undef unless $t->is_exported($vol);

    # FC resolves the LUN by its WWID (the dm map when multipathd has one).
    if (_is_fc($scfg)) {
        my $fc_path = $t->volume_device_path($vol);
        return wantarray ? ($fc_path, $vmid, $vtype) : $fc_path;
    }

    # Same contract for multipath: no descriptor means no derivable device.
    return wantarray ? (undef, $vmid, $vtype) : undef
        if $scfg->{multipath} && !_has_wwid($vol);

    # QuantaStor presents each volume as a dedicated iSCSI target at LUN 0
    # on the wire. The 'lun' field in volume_get is an internal QuantaStor
    # concept (position within a host group) and does not match the actual
    # iSCSI LUN number seen by the initiator. With multipath, the dm device.
    my $path = $scfg->{multipath}
        ? $t->map_path(_wwid($vol))
        : $t->device_path($vol->{iqn}, 0);

    return wantarray ? ($path, $vmid, $vtype) : $path;
}

=head2 volume_size_info($scfg, $storeid, $volname, $timeout)

Returns the volume size in bytes (scalar context) or
C<($size, $format, $used, $parent)> in list context.

=cut

sub volume_size_info {
    my ($class, $scfg, $storeid, $volname, $timeout) = @_;

    # PVE's short timeout for local size probes is not an HTTP timeout.
    my $name = _qs_name($class, $scfg, $volname);
    my $vol  = _client($scfg, $storeid)->volume_get($name);

    my $size = $vol->{size} // 0;
    return wantarray ? ($size, 'raw', 0, undef) : $size;
}

# ---------------------------------------------------------------------------
# Storage activation
# ---------------------------------------------------------------------------

=head2 activate_storage($storeid, $scfg, $cache)

Verifies API connectivity and ensures this PVE node is registered as an
initiator host in QuantaStor.  Called once per storage mount.

Dies if this node's initiator name is already registered under another
node's C<-pve> host name; the message gives the C<qs> command that fixes it.

=cut

sub activate_storage {
    my ($class, $storeid, $scfg, $cache) = @_;

    my $client = _client($scfg, $storeid);
    my $t      = _transport($scfg, $storeid);

    # Verify connectivity — will die on network/auth failure.
    delete $cache->{quantastor}{$storeid} if $cache;
    my $pool = $client->pool_get(_raw_pool_id($scfg->{pool_id}));

    die "QuantaStor storage '$storeid': multipath (or FC) is enabled but multipath-tools "
      . "is not installed on this node (apt install multipath-tools)\n"
        if ($scfg->{multipath} || _is_fc($scfg)) && !grep { -x "$_/multipathd" } qw(/usr/sbin /sbin);

    # Register this node as a QuantaStor host if it isn't already. An FC host
    # contributes every HBA port WWPN so a single ACL covers all paths.
    my ($iqn, @extra) = $t->initiator_ids();
    my $host_id = $client->ensure_host_registered(hostname() . '-pve', $iqn,
        storeid          => $storeid,
        initiator_label  => _is_fc($scfg) ? 'FC port name (WWPN)' : 'iSCSI initiator name',
        description      => 'Registered by Proxmox VE QuantaStor plugin',
        extra_initiators => \@extra);

    if ($cache) {
        $cache->{quantastor}{$storeid}{pool} = $pool;
        # Only the next iSCSI ACL presence check in this PVE call may reuse
        # this identity. FC grants and all removals always resolve it afresh.
        $cache->{quantastor}{$storeid}{host} = { iqn => $iqn, id => $host_id } unless _is_fc($scfg);
    }
    return 1;
}

=head2 deactivate_storage($storeid, $scfg, $cache)

No-op — iSCSI sessions are torn down per-volume in C<deactivate_volume>.

=cut

sub deactivate_storage {
    my ($class, $storeid, $scfg, $cache) = @_;
    return 1;
}

# ---------------------------------------------------------------------------
# Volume activation (iSCSI login/logout)
# ---------------------------------------------------------------------------

# This node's identity for QuantaStor ACL calls. They resolve a host by IQN,
# name or ID but not by WWPN, so FC passes the ID of the host holding the WWPN.
sub _acl_initiator {
    my ($client, $scfg, $t) = @_;
    my $id = $t->initiator_id();
    return $id unless _is_fc($scfg);
    my $host = $client->host_get($id);
    die "QuantaStor: this node's FC port $id is not registered on QuantaStor "
      . "(activate the storage first)\n" unless $host;
    return $host->{id};
}

# Return 1 if we added an ACL, 0 if this node already had access.
#
# QuantaStor can return a freshly cloned volume before SCST has created its
# iSCSI target (clone is served by an async ZFS "instant replica"), and the
# ACL add can fail with a transient 5xx. Retry "HTTP 500 interrupted by signal"
# from the appliance, not the same status synthesized by LWP on task cancellation.
# Transient connect failures are safe to retry too, but a lost reply is not.
#
# $force skips the "already has access" check (activate_volume's repair path).
sub _acl_add {
    my ($client, $scfg, $storeid, $vol_id, $iqn, $what, $force, $cache) = @_;

    # Even a redundant add reconfigures the whole SCSI target. If we cannot
    # confirm access, let the normal add decide whether activation can proceed.
    my $present = !$force && eval {
        my $host = $cache ? delete $cache->{quantastor}{$storeid}{host} : undef;
        my $host_id = _is_fc($scfg) ? $iqn
            : $host && $host->{iqn} eq $iqn ? $host->{id}
            : ($client->host_get($iqn) // {})->{id};
        $host_id && grep {
            ($_->{hostId} // '') eq $host_id && ($_->{storageVolumeId} // $vol_id) eq $vol_id
        } @{ $client->volume_acl_enum($vol_id) };
    };
    die $@ if !$force && $@ =~ $TASK_ABORT;
    return 0 if $present;

    # Connection setup alone can consume the full budget. Never restart it
    # for a retry, or leave the cached UA with a shorter timeout.
    my $ua = $client->_ua;
    my $deadline = $client->{_time}->() + $client->{timeout};
    my $timeout = $ua->can('timeout') ? $ua->timeout : undef;
    my $remaining = $client->{timeout};
    my $acl_err;
    for my $attempt (1 .. $ACL_ADD_ATTEMPTS) {
        my $retry_http;
        my $limit = defined $timeout && $remaining > 0 && ($timeout <= 0 || $remaining < $timeout);
        $ua->timeout($remaining) if $limit;
        eval { $client->volume_acl_add($vol_id, $iqn, \$retry_http) };
        $acl_err = $@;
        $ua->timeout($timeout) if $limit;
        return 1 unless $acl_err;
        die $acl_err if $acl_err =~ $TASK_ABORT;
        last unless $retry_http && $attempt < $ACL_ADD_ATTEMPTS;
        last if $client->{_time}->() + $ACL_ADD_RETRY_SECS >= $deadline;
        _logger($storeid)->(warning =>
            "$what failed (attempt $attempt/$ACL_ADD_ATTEMPTS), retrying: $acl_err");
        $client->{_sleep}->($ACL_ADD_RETRY_SECS);
        $remaining = $deadline - $client->{_time}->();
        last if $remaining <= 0;
        $remaining = $client->{timeout} if $remaining > $client->{timeout};
    }
    die $acl_err;
}

=head2 activate_volume($storeid, $scfg, $volname, $snapname, $cache)

Grants this node access to the volume via ACL and logs in to the iSCSI target.
With C<$snapname>, activates that snapshot's volume instead (vzdump snapshot
mode mounts a container's snapshot read-only to back it up).

=cut

sub activate_volume {
    my ($class, $storeid, $scfg, $volname, $snapname, $cache) = @_;

    # A QuantaStor snapshot is a volume with its own iSCSI target.
    my $name   = _qs_name($class, $scfg, $volname);
    $name      = _snap_vol_name($name, $snapname) if defined $snapname;
    my $client = _client($scfg, $storeid);
    my $t      = _transport($scfg, $storeid);

    my $vol = $client->volume_get($name);

    die "QuantaStor activate_volume: volume '$name' has no "
      . (_is_fc($scfg) ? 'SCSI device identifier' : 'iSCSI target (iqn)')
      . " — the LUN may not be exported yet on the appliance\n"
        unless $t->is_exported($vol);

    my $iqn = _acl_initiator($client, $scfg, $t);

    # Grant access then login — order matters.
    my $added = _acl_add($client, $scfg, $storeid, $vol->{id}, $iqn,
        "activate_volume: ACL add for '$name'", 0, $cache);

    my $err = _attach_volume($scfg, $t, $vol);
    if (!$err) {
        $client->remember_path($name, $vol);
        return 1;
    }
    die $err if $added || $err =~ $TASK_ABORT;

    # The skipped add trusted QuantaStor's ACL list. If the target turned this
    # node away, re-send it once, which re-pushes the target config as every
    # activation did before the skip. A transport failure is not repaired: the
    # re-add would pause the whole target and could not help.
    my $log  = _logger($storeid);
    my $what = "activate_volume: '$name' did not attach although QuantaStor lists "
             . "this node's ACL";
    my $why  = _access_failure($scfg, $err);
    my $skip = !$why ? 'not a refusal by the target'
        # exit 21 alone ("no node record") also follows a discovery that never
        # reached the portal; 19/24 are answers from the target itself.
        : $why eq 'no-record' && !$t->portal_reachable() ? 'the iSCSI portal did not answer'
        : _acl_repair_allowed($storeid, $vol->{id});
    if ($skip) {
        $log->(($why ? 'warning' : 'info') => "$what; not re-adding it: $skip");
        die $err;
    }
    $log->(warning => "$what; re-adding the ACL and retrying once: $err");
    eval { _acl_add($client, $scfg, $storeid, $vol->{id}, $iqn,
        "activate_volume: ACL re-add for '$name'", 1) };
    die $@ if $@ =~ $TASK_ABORT;
    die "$err" . "QuantaStor activate_volume: the ACL re-add also failed: $@" if $@;
    # Drop a session left without its LUN, so the retry logs in fresh.
    eval { _logout($scfg, $t, $vol) } unless _is_fc($scfg);
    die $@ if $@ =~ $TASK_ABORT;
    $err = _attach_volume($scfg, $t, $vol);
    die $err if $err;
    $client->remember_path($name, $vol);
    return 1;
}

# Why an attach error looks like the target refused this node rather than a
# transport problem: 'refused' for iscsiadm exit 19 (fatal login) or 24
# (authorization), or a login/rescan that produced no LUN or map; 'no-record'
# for exit 21 alone; '' otherwise. FC errors carry no iscsiadm codes.
sub _access_failure {
    my ($scfg, $err) = @_;
    return 'refused' if $err =~ /did not appear/;
    return '' if _is_fc($scfg);
    my %codes = map { $_ => 1 } $err =~ /(?:exit code |\(rc=)(\d+)\b/g;
    return 'refused'   if $codes{19} || $codes{24};
    return 'no-record' if $codes{21};
    return '';
}

# '' if a repair may run now, else why not. One repair per storage per node per
# $ACL_REPAIR_STORAGE_SECS and per volume per node per $ACL_REPAIR_COOLDOWN_SECS,
# so a fault that refuses every volume (or a restart storm) pauses the target
# at most once per window instead of once per volume.
sub _acl_repair_allowed {
    my ($storeid, $vol_id) = @_;
    my ($skey, $vkey) = map { (my $k = $_) =~ s/[^\w-]/_/g; $k } $storeid, $vol_id;
    # Serialize check-and-claim across processes on this node.
    mkdir $ACL_REPAIR_STAMP_DIR, 0700 unless -d $ACL_REPAIR_STAMP_DIR;
    my $lock;
    flock($lock, LOCK_EX) if open($lock, '>>', "$ACL_REPAIR_STAMP_DIR/acl-repair.lock");
    my ($sstamp, $vstamp) = map { "$ACL_REPAIR_STAMP_DIR/acl-repair-$_" } "storage-$skey", $vkey;
    return "already repaired within ${ACL_REPAIR_COOLDOWN_SECS}s"
        if _stamp_fresh($vstamp, $ACL_REPAIR_COOLDOWN_SECS);
    return "another volume on this storage was repaired within ${ACL_REPAIR_STORAGE_SECS}s"
        unless _take_stamp($sstamp, $ACL_REPAIR_STORAGE_SECS);
    _take_stamp($vstamp, $ACL_REPAIR_COOLDOWN_SECS);
    return '';
}

# True if the stamp exists and is younger than $secs. A stamp from the future
# (clock stepped back) counts as expired.
sub _stamp_fresh {
    my ($path, $secs) = @_;
    my $mtime = (stat $path)[9] // return 0;
    my $age = time() - $mtime;
    return $age >= 0 && $age < $secs ? 1 : 0;
}

# Claim a stamp file unless a fresh one exists (caller holds the lock). Returns
# 1 if claimed, 0 if a fresh claim exists. If the stamp cannot be written, the
# repair still runs, without a cooldown.
sub _take_stamp {
    my ($path, $secs) = @_;
    return 0 if _stamp_fresh($path, $secs);
    if (open my $fh, '>', $path) { close $fh }
    return 1;
}

# Log in and wait for the device; return the error instead of dying.
sub _attach_volume {
    my ($scfg, $t, $vol) = @_;
    eval {
        _login($scfg, $t, $vol);
        # With multipath, _login already waited for the dm map.
        return if $scfg->{multipath} && !_is_fc($scfg);

        # Wait for the device link before returning. PVE expects activate_volume
        # to leave the device usable; if we return before udev creates the symlink,
        # QEMU fails to open the disk with a confusing low-level error.
        unless ($t->wait_for_attached($vol)) {
            my $dev   = $t->volume_device_path($vol);
            my $label = _is_fc($scfg) ? 'FC' : 'iSCSI';
            die "QuantaStor activate_volume: $label device '$dev' did not appear "
              . "after 30s — " . $t->missing_device_hint() . "\n";
        }
    };
    return $@ || undef;
}

=head2 deactivate_volume($storeid, $scfg, $volname, $snapname, $cache)

Detaches the volume and revokes access for this node unless C<keep_acl> is set on iSCSI storage.

=cut

sub deactivate_volume {
    my ($class, $storeid, $scfg, $volname, $snapname, $cache) = @_;

    my $name   = _qs_name($class, $scfg, $volname);
    $name      = _snap_vol_name($name, $snapname) if defined $snapname;
    my $client = _client($scfg, $storeid);
    my $t      = _transport($scfg, $storeid);

    # Use caller-supplied resolved volume when provided (avoids TOCTOU re-lookup
    # during volume_snapshot_delete), else query QuantaStor directly.
    my $vol = (ref($cache) eq 'HASH' && ref($cache->{_resolved_vol}) eq 'HASH')
        ? $cache->{_resolved_vol}
        : $client->volume_get_or_undef($name);
    return 1 unless $vol;

    my $host = _keep_acl($scfg) ? undef : $client->host_get($t->initiator_id());

    # Logout first, then remove ACL — reverse of activate_volume.
    _logout($scfg, $t, $vol);

    $client->volume_acl_remove($vol->{id}, $host->{id}) if $host;

    return 1;
}

# ---------------------------------------------------------------------------
# Volume allocation / deallocation
# ---------------------------------------------------------------------------

=head2 alloc_image($storeid, $scfg, $vmid, $fmt, $name, $size)

Creates a new volume in QuantaStor.  C<$size> is in kilobytes (PVE convention).
Returns the volname (not the full volid).

Volumes are thin provisioned unless C<sparse 0> is set in the storage
configuration (the C<sparse> option defaults to on for this plugin).

=cut

sub alloc_image {
    my ($class, $storeid, $scfg, $vmid, $fmt, $name, $size) = @_;

    die "unsupported format '$fmt' — quantastor storage only supports 'raw'\n"
        if $fmt ne 'raw';

    die "illegal name '$name' — should be 'vm-$vmid-*'\n"
        if $name && $name !~ m/^vm-$vmid-/;

    my $auto = !defined $name;
    $name //= $class->find_free_diskname($storeid, $scfg, $vmid, $fmt);

    my $client   = _client($scfg, $storeid);
    my $pool_raw = _raw_pool_id($scfg->{pool_id});

    # A volume created moments ago can be missing from the enum that
    # find_free_diskname reads, so an auto-picked name may already exist.
    # QuantaStor refuses it with err=9; move on to the next disk number.
    for my $attempt (1 .. $ALLOC_NAME_ATTEMPTS) {
        # Default to thin; 'sparse 0' in storage.cfg opts into thick (100% reserved).
        eval { $client->volume_create(_prefix($scfg) . $name, $size, $pool_raw,
            thin => $scfg->{sparse} // 1) };
        return $name unless $@;
        die $@ unless $auto && $@ =~ /err=9\b/ && $attempt < $ALLOC_NAME_ATTEMPTS;
        _logger($storeid)->(warning =>
            "alloc_image: '$name' already exists on QuantaStor, trying the next disk number");
        $name =~ s/(\d+)$/$1 + 1/e;
    }
}

=head2 free_image($storeid, $scfg, $volname, $isBase)

Deactivates and permanently deletes a volume (and all its snapshots).

=cut

sub free_image {
    my ($class, $storeid, $scfg, $volname, $isBase) = @_;

    my $name   = _qs_name($class, $scfg, $volname);
    my $client = _client($scfg, $storeid);
    my $t      = _transport($scfg, $storeid);

    # Idempotent: if the volume is already gone on QuantaStor, treat as success.
    # PVE retries deletes on some failure paths; raising "not found" would
    # create a stuck state.
    my $vol = $client->volume_get_or_undef($name);
    return undef unless $vol;

    # Always attempt local detach independently of appliance host lookup so a
    # transient hostGet failure can never bypass the busy-map EBUSY safety guard.
    eval { _logout($scfg, $t, $vol) };
    if (my $logout_err = $@) {
        die $logout_err if $logout_err =~ $TASK_ABORT;
        # Never force-delete a volume whose local multipath map is still busy/open.
        die $logout_err if $logout_err =~ /refusing to delete paths|still in use|EBUSY/i;
        warn "free_image teardown warning for '$volname': $logout_err";
    }

    # Best-effort ACL cleanup. A volume whose host has already been removed on
    # the appliance should still be deletable.
    eval {
        my $iqn  = $t->initiator_id();
        my $host = $client->host_get($iqn);
        $client->volume_acl_remove($vol->{id}, $host->{id}) if ref $host eq 'HASH' && defined $host->{id};
    };
    die $@ if $@ =~ $TASK_ABORT;
    warn "free_image teardown warning for '$volname': $@" if $@;

    # Force-delete + cascade so snapshots of this volume go too. PVE expects
    # free_image to leave nothing behind for this volname.
    eval { $client->volume_delete($vol->{id}, delete_options => 4, flags => 2) };
    if (my $err = $@) {
        die $err if $err =~ $TASK_ABORT;
        # Retry only a failed snapshot cascade. QuantaStor can briefly refuse
        # the parent delete after target teardown (err=493 DELETE_ZVOL_FAILED).
        # The cascade may already have deleted some snapshots, so tolerate
        # missing snapshots during cleanup before retrying the parent.
        my $snaps = $vol->{snapshotIdList};
        die $err unless ref $snaps eq 'ARRAY' && @$snaps;

        warn "free_image: cascade delete of '$volname' failed, retrying with "
           . scalar(@$snaps) . " individual snapshot delete(s): $err";
        for my $snap_id (@$snaps) {
            eval { $client->volume_delete($snap_id, flags => 2) };
            die $@ if $@ && !$client->volume_not_found($@);
        }
        my $deleted = 0;
        my $last_err = $err;
        for my $attempt (1 .. 3) {
            eval { $client->volume_delete($vol->{id}, delete_options => 4, flags => 2) };
            if (!$@) { $deleted = 1; last }
            $last_err = $@;
            die $last_err if $last_err =~ $TASK_ABORT;
            if ($client->volume_not_found($last_err)) { $deleted = 1; last }
            sleep 10 if $attempt < 3;   # ride out the post-teardown busy window
        }
        die $last_err unless $deleted;
    }
    return undef;
}

=head2 volume_resize($scfg, $storeid, $volname, $size, $running, $snapname)

Grows a volume to C<$size> bytes.  Shrinking is not supported by QuantaStor.
Dies if C<$snapname> is set: resizing a snapshot is not supported.

=cut

sub volume_resize {
    my ($class, $scfg, $storeid, $volname, $size, $running, $snapname) = @_;

    # Storage API 15: only snapshot-as-volume-chain storages resize a snapshot.
    die "resizing a snapshot is not supported on QuantaStor storage\n" if defined $snapname;

    my $name   = _qs_name($class, $scfg, $volname);
    my $client = _client($scfg, $storeid);

    my $vol      = $client->volume_get($name);
    my $pool_raw = _raw_pool_id($scfg->{pool_id});

    # flags=2 forces the resize through QuantaStor's "active session" check
    # ([err=76]). This is essential for running VMs: logging out the iSCSI
    # session would destroy the kernel block device QEMU has bound to its
    # open fd, breaking the disk for the live guest. With force, the resize
    # happens online and QEMU's fd stays valid against the same /dev/sdX.
    $client->volume_resize($vol->{id}, $pool_raw, $size, flags => 2);

    # Always rescan — the iSCSI session is typically still alive even for
    # stopped VMs (PVE doesn't call deactivate_volume on stop for shared
    # iSCSI). Without a rescan, the kernel keeps its cached pre-resize LUN
    # geometry; QEMU's next block_resize QMP (running) or fresh VM start
    # (stopped) would then see the stale size. rescan is a no-op when no
    # session is active.
    my $t = _transport($scfg, $storeid);
    if (_is_fc($scfg)) {
        warn "volume_resize: rescan failed for '$name' — kernel LUN geometry may be stale\n"
            unless $t->rescan_volume($vol);
        return $size;
    }
    if ($scfg->{multipath}) {
        # Every path must see the new size before the map can grow.
        if ($t->rescan_all($vol->{iqn})) {
            warn "volume_resize: multipathd resize failed for '$name' — kernel LUN geometry may be stale\n"
                unless $t->resize_map(_wwid($vol));
        }
        return $size;
    }
    unless ($t->rescan($vol->{iqn})) {
        warn "volume_resize: rescan failed for '$name' — "
           . "kernel LUN geometry may be stale; QEMU block_resize may fail\n";
    }

    return $size;
}

# ---------------------------------------------------------------------------
# Snapshot management
# ---------------------------------------------------------------------------

=head2 volume_snapshot($scfg, $storeid, $volname, $snap)

Takes a snapshot of C<$volname> with label C<$snap>.
The QuantaStor snapshot volume is named C<${volname}_${snap}>.

=cut

sub volume_snapshot {
    my ($class, $scfg, $storeid, $volname, $snap) = @_;

    my $name      = _qs_name($class, $scfg, $volname);
    my $snap_name = _snap_vol_name($name, $snap);

    _client($scfg, $storeid)->volume_snapshot($name, $snap_name);

    return undef;
}

=head2 volume_snapshot_delete($scfg, $storeid, $volname, $snap, $running)

Deletes the QuantaStor snapshot volume for C<$snap>.

=cut

sub volume_snapshot_delete {
    my ($class, $scfg, $storeid, $volname, $snap, $running) = @_;

    my $name      = _qs_name($class, $scfg, $volname);
    my $snap_name = _snap_vol_name($name, $snap);

    my $client = _client($scfg, $storeid);
    # Idempotent: if the snapshot is already gone, treat as success.
    my $snap_vol = $client->volume_get_or_undef($snap_name);
    return undef unless $snap_vol;

    # vzdump never deactivates the snapshot it mounted; drop our session first
    # using the exact resolved $snap_vol (no second name lookup that could race
    # with a concurrent snapshot replace).
    my $t = _transport($scfg, $storeid);
    $class->deactivate_volume($storeid, $scfg, $volname, $snap, { _resolved_vol => $snap_vol })
        if $t->is_exported($snap_vol) && $t->is_attached($snap_vol);

    # Force-delete: PVE expects volume_snapshot_delete to remove the snapshot
    # even if QuantaStor considers it busy.
    #
    # Appliances without the server-side fix refuse to destroy a freshly
    # created snapshot zvol (err=493 DELETE_ZVOL_FAILED, "Dataset is busy") for
    # a few minutes after creation. A single failure here leaves the guest in a
    # snapshot-delete lock, so ride out that window; the same delete succeeds
    # once it closes. Any other fault is real and must still fail immediately.
    my $deleted = 0;
    my $del_err;
    for my $attempt (1 .. $SNAP_DELETE_ATTEMPTS) {
        eval { $client->volume_delete($snap_vol->{id}, flags => 2) };
        if (!$@) { $deleted = 1; last }
        $del_err = $@;
        # The appliance's own deferred retry may have finished the job meanwhile.
        if ($client->volume_not_found($del_err)) { $deleted = 1; last }
        die $del_err unless $del_err =~ /err=493\b/;
        _logger($storeid)->(warning =>
            "volume_snapshot_delete: snapshot '$snap_name' busy on QuantaStor "
          . "(attempt $attempt/$SNAP_DELETE_ATTEMPTS), retrying: $del_err");
        sleep $SNAP_DELETE_RETRY_SECS if $attempt < $SNAP_DELETE_ATTEMPTS;
    }
    die $del_err unless $deleted;

    return undef;
}

=head2 volume_rollback_is_possible($scfg, $storeid, $volname, $snap, $blockers)

Asserts that C<$snap> is the most recent snapshot of C<$volname>.
Dies if the rollback is blocked; pushes blocker names onto C<$blockers> if provided.

=cut

sub volume_rollback_is_possible {
    my ($class, $scfg, $storeid, $volname, $snap, $blockers) = @_;

    my $name       = _qs_name($class, $scfg, $volname);
    my $snap_name  = _snap_vol_name($name, $snap);
    my $client     = _client($scfg, $storeid);

    my $target = $client->volume_get($snap_name);
    die "can't rollback — snapshot '$snap' does not exist on '$volname'\n"
        unless defined $target->{id} && length $target->{id};
    my $target_id = lc $target->{id};

    my $timestamp = qr/\A(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.(\d+))?([+-]\d\d:\d\d|Z)\z/a;
    my $get_ts = $target->{createdTimeStamp} // '';
    die "can't rollback — snapshot '$snap' has an invalid timestamp\n"
        if ref $get_ts || $get_ts !~ $timestamp;
    my $get_time = $1 . '.' . ($2 // '');
    my $offset = $3 eq 'Z' ? '+00:00' : $3;
    $get_time =~ s/0+\z//;
    my $pool_id = lc($target->{storagePoolId} // '');

    my $parent_id = lc($target->{snapshotParent} // '')
        or die "can't rollback — snapshot '$snap' has no parent volume\n";

    # QuantaStor rebuilds snapshotIdList from the volume rows on each read.
    # Only ordinary API errors can fall back, never task aborts or auth failures.
    my $api_error = qr/\AQuantaStor API (?:error in|call) '/;
    my $parent = eval { $client->volume_get($target->{snapshotParent}) };
    die $@ if $@ && ($@ =~ $TASK_ABORT || $@ =~ /\berr=26\b/i || $@ !~ $api_error);
    my $ids = $parent && lc($parent->{id} // '') eq $parent_id ? $parent->{snapshotIdList} : undef;
    my @valid = ref $ids eq 'ARRAY' ? grep { defined $_ && !ref $_ && length $_ } @$ids : ();
    my %known = map { lc($_) => 1 } @valid;
    my $trusted = $known{$target_id} && @valid == @$ids;
    return 1 if $trusted && keys(%known) == 1;

    my $check_siblings = sub {
        my ($rows, $scoped) = @_;
        my %missing = %known;
        my ($blocked, $matched) = (0, 0);
        my ($target_ts, @siblings);
        for my $item (@$rows) {
            my $id = lc($item->{id} // '');
            my $parent = ref($item->{snapshotParent}) ? '' : lc($item->{snapshotParent} // '');
            my $flag = $item->{isSnapshot} // '';
            unless ($flag eq '1' && $parent eq $parent_id) {
                next if $scoped;
                # A foreign pool only excuses an unknown row, never a known ID or parent link.
                my $pool = $item->{storagePoolId} // '';
                my $foreign = !ref($pool) && length($pool) && length($pool_id) && lc($pool) ne $pool_id;
                my $unknown = $flag eq '1' ? !length($parent) : $flag ne '0';
                die "can't rollback — cannot verify snapshot '$id' on '$volname'\n"
                    if $known{$id} || $parent eq $parent_id || (!$foreign && $unknown);
                next;
            }
            my $ts = $item->{createdTimeStamp} // '';
            if (ref $ts || $ts !~ $timestamp) {
                next if $scoped;
                die "can't rollback — invalid snapshot timestamp on '$volname'\n";
            }
            my $time = $1 . '.' . ($2 // '');
            my $zone = $3 eq 'Z' ? '+00:00' : $3;
            $time =~ s/0+\z//;
            die "can't rollback — inconsistent timestamp offsets on '$volname'\n" if $zone ne $offset;
            $matched++ if delete $missing{$id};
            if ($id eq $target_id) {
                die "can't rollback — conflicting timestamps for snapshot '$snap'\n" if $time ne $get_time;
                $target_ts = $time;
            } else {
                push @siblings, [$time, $item->{name}];
            }
        }
        # Compare timestamps from the same listing, regardless of response order.
        return 0 if $scoped && !defined $target_ts;
        die "can't rollback — full listing is missing target snapshot '$snap' on '$volname'\n"
            unless defined $target_ts;
        for my $sibling (@siblings) {
            next if $sibling->[0] lt $target_ts;
            $blocked = 1;
            push @$blockers, $sibling->[1] if defined $blockers;
        }
        die "can't rollback — '$snap' is not the most recent snapshot on '$volname'\n" if $blocked;
        return !%missing && $matched == @$rows if $scoped;
        return 1;
    };

    if ($trusted) {
        my $rows = eval { $client->volume_enum(\@valid, no_fallback => 1) };
        die $@ if $@ && ($@ =~ $TASK_ABORT || $@ =~ /\berr=26\b/i || $@ !~ $api_error);
        return 1 if $rows && $check_siblings->($rows, 1);
    }

    # A retention schedule may have deleted a sibling since the parent read.
    # A missing sibling is fine; a present one must still be verifiable.
    my $all = eval { $client->volume_enum() };
    die $@ if $@ =~ $TASK_ABORT || $@ =~ /\berr=26\b/i;
    die "can't rollback — failed to enumerate snapshots for '$volname': $@" if $@;
    return $check_siblings->($all, 0);
}

=head2 volume_snapshot_rollback($scfg, $storeid, $volname, $snap)

Rolls C<$volname> back to C<$snap> after logout. Adds this node's ACL if needed
and removes it after rollback unless C<keep_acl> is set on iSCSI storage.
PVE activates the volume on the next start.

=cut

sub volume_snapshot_rollback {
    my ($class, $scfg, $storeid, $volname, $snap) = @_;

    my $name      = _qs_name($class, $scfg, $volname);
    my $snap_name = _snap_vol_name($name, $snap);
    my $client    = _client($scfg, $storeid);
    my $t         = _transport($scfg, $storeid);

    my $vol = $client->volume_get($name);

    # PVE guarantees QEMU is stopped before calling this hook, but the iSCSI
    # session may still be lingering (kernel session outlives the QEMU process).
    # Log out so QuantaStor will accept the rollback on an otherwise-idle target.
    # Do NOT re-login here — PVE calls activate_volume when the VM next starts.
    _logout($scfg, $t, $vol) if $t->is_attached($vol);

    # PVE-side logout returns before QuantaStor's server-side session tracker
    # GCs the connection. Volume rollback rejects on an active QS session, so
    # poll QS until it agrees the target is idle. If it never clears (e.g.
    # another cluster node still holds a session on this shared volume), fail
    # with an actionable message instead of letting QS reject with [err=76].
    my $poll_error;
    unless ($client->wait_for_session_gone($vol->{id}, undef, \$poll_error, $name)) {
        die "QuantaStor rollback: session clearance could not be confirmed for '$name': $poll_error\n"
            if defined $poll_error;
        die "QuantaStor rollback: volume '$name' still has an active session "
          . "after waiting — another node may have it open. Ensure the VM is "
          . "stopped on all nodes and retry.\n";
    }

    # QuantaStor rebuilds the target (and so its LUN size) on rollback only
    # while a host is assigned. Without one, a rollback past a resize leaves
    # the LUN at the larger size.
    my $iqn = _acl_initiator($client, $scfg, $t);
    _acl_add($client, $scfg, $storeid, $vol->{id}, $iqn,
        "volume_snapshot_rollback: ACL add for '$name'");
    eval { $client->volume_rollback($vol->{id}, $snap_name) };
    my $err = $@;
    die $err if $err =~ $TASK_ABORT;

    if (!_keep_acl($scfg)) {
        eval {
            my $host = $client->host_get($iqn);
            $client->volume_acl_remove($vol->{id}, $host->{id}) if $host;
        };
        die $@ if $@ =~ $TASK_ABORT;
        warn "volume_snapshot_rollback: could not remove the ACL for '$name': $@" if $@;
    }
    die $err if $err;

    return undef;
}

# ---------------------------------------------------------------------------
# Template and clone
# ---------------------------------------------------------------------------

=head2 create_base($storeid, $scfg, $volname)

Converts a VM disk into a reusable base image:

  1. Log out / remove ACL
  2. Rename  vm-<vmid>-disk-N  →  base-<vmid>-disk-N
  3. Take a template snapshot  (template-base-<vmid>-disk-N)
  4. Re-grant ACL / log back in

Returns the new base volname.

=cut

sub create_base {
    my ($class, $storeid, $scfg, $volname) = @_;

    my ($vtype, $pve_name, $vmid, $basename, $basevmid, $isBase) =
        $class->parse_volname($volname);

    die "create_base not possible with an existing base image\n" if $isBase;

    (my $pve_newname = $pve_name) =~ s/^vm-/base-/;

    # QuantaStor names; the volname returned to PVE stays unprefixed.
    my $name    = _prefix($scfg) . $pve_name;
    my $newname = _prefix($scfg) . $pve_newname;

    my $client = _client($scfg, $storeid);
    my $t      = _transport($scfg, $storeid);
    my $iqn    = _acl_initiator($client, $scfg, $t);

    my $vol  = $client->volume_get($name);
    my $host = $client->host_get($iqn);

    # Take offline.
    _logout($scfg, $t, $vol);
    $client->volume_acl_remove($vol->{id}, $host->{id}) if $host;

    # Rename rejects active sessions. PVE's shared-storage lock alarm can
    # interrupt this wait before the client deadline (see docs/limitations.md).
    my $poll_error;
    unless ($client->wait_for_session_gone($vol->{id}, undef, \$poll_error, $name)) {
        die "QuantaStor create_base: session clearance could not be confirmed for '$name': $poll_error\n"
            if defined $poll_error;
        die "QuantaStor create_base: volume '$name' still has an active session "
          . "after waiting — another node may have it open. Ensure the VM is "
          . "stopped on all nodes and retry.\n";
    }

    # Rename to base- convention. Re-fetch after rename to get the canonical IQN
    # rather than relying on volume_modify's return shape, which varies across
    # QS versions (bare object vs task-wrapper vs iqn absent).
    $client->volume_modify($vol->{id}, $newname);
    my $new_vol = $client->volume_get($newname);

    # Re-grant access and bring online.
    $client->volume_acl_add($vol->{id}, $iqn);
    _login($scfg, $t, $new_vol);

    # Create the template snapshot that clone_image will clone from.
    my $template_snap = _prefix($scfg) . "template-$pve_newname";
    $client->volume_snapshot($newname, $template_snap,
        description => 'Template snapshot created by Proxmox VE');

    my $newvolname = $basename ? "$basename/$pve_newname" : $pve_newname;
    return $newvolname;
}

=head2 clone_image($scfg, $storeid, $volname, $vmid, $snap)

Clones a base image's template snapshot into a new VM disk volume.

=cut

sub clone_image {
    my ($class, $scfg, $storeid, $volname, $vmid, $snap) = @_;

    my ($vtype, $name, undef, undef, undef, $isBase) =
        $class->parse_volname($volname);

    die "clone_image only works on base images\n" unless $isBase;

    my $client      = _client($scfg, $storeid);
    my $t           = _transport($scfg, $storeid);
    my $iqn         = _acl_initiator($client, $scfg, $t);
    my $template_snap = _prefix($scfg) . "template-$name";
    my $newname     = $class->find_free_diskname($storeid, $scfg, $vmid, 'raw');

    # Same race as alloc_image: the auto-picked name may already exist (err=9).
    my $result;
    for my $attempt (1 .. $ALLOC_NAME_ATTEMPTS) {
        $result = eval { $client->volume_clone($template_snap, _prefix($scfg) . $newname,
            description => "Cloned from $name by Proxmox VE (vmid $vmid)") };
        last unless $@;
        die $@ unless $@ =~ /err=9\b/ && $attempt < $ALLOC_NAME_ATTEMPTS;
        _logger($storeid)->(warning =>
            "clone_image: '$newname' already exists on QuantaStor, trying the next disk number");
        $newname =~ s/(\d+)$/$1 + 1/e;
    }

    # The clone API returns { obj => { id => ..., iqn => ... } } on success.
    my $new_vol = (ref $result eq 'HASH' && $result->{obj}) ? $result->{obj} : $result;

    # Grant access and login to the new clone. Multipath and FC need the
    # clone's deviceDescriptor, which the clone response may not carry.
    $client->volume_acl_add($new_vol->{id}, $iqn);
    $new_vol = $client->volume_get(_prefix($scfg) . $newname) if $scfg->{multipath} || _is_fc($scfg);
    _login($scfg, $t, $new_vol);

    return $newname;
}

# ---------------------------------------------------------------------------
# Feature advertisement
# ---------------------------------------------------------------------------

=head2 volume_has_feature($scfg, $feature, $storeid, $volname, $snapname, $running)

Declares which PVE features this plugin supports.

=cut

sub volume_has_feature {
    my ($class, $scfg, $feature, $storeid, $volname, $snapname, $running) = @_;

    # Keyed on volume role (current/snap/base) derived from the name, not on
    # content type: container rootfs volumes are the same raw vm-/base- shape
    # as VM disks, so they inherit the same snapshot/clone/template/copy support.
    my $features = {
        snapshot  => { current => 1, snap => 1 },
        clone     => { base    => 1 },
        template  => { current => 1 },
        copy      => { base    => 1, current => 1, snap => 1 },
        sparseinit => { base   => 1, current => 1 },
    };

    my ($vtype, $name, $vmid, $basename, $basevmid, $isBase) =
        $class->parse_volname($volname);

    my $key = $snapname ? 'snap' : ($isBase ? 'base' : 'current');

    return 1 if $features->{$feature}{$key};
    return undef;
}

=head2 get_identity($scfg, $storeid)

Returns the QuantaStor storage pool UUID, so every storage entry on the same
pool (from any Proxmox cluster) reports the same identity. It survives HA
pool failover. The UUID can be served from cache for up to five minutes.
On a cache miss an unreachable appliance causes the lookup to die.

=cut

sub get_identity {
    my ($class, $scfg, $storeid) = @_;
    return _client($scfg, $storeid)->pool_uuid(_raw_pool_id($scfg->{pool_id}));
}

=head2 storage_can_replicate

Returns 0 — replication is not supported in this release.

=cut

sub storage_can_replicate {
    my ($class, $scfg, $storeid, $format) = @_;
    return 0;
}

=head2 volume_snapshot_needs_fsfreeze

Returns 1 so PVE freezes a container's root filesystem before snapshotting.

An LXC container's rootfs is a live ext4 mounted on the iSCSI LUN, so a
QuantaStor volume snapshot taken while it is mounted would otherwise capture a
crash-consistent (dirty) filesystem. Freezing first makes the snapshot
filesystem-consistent. Same rationale as C<RBDPlugin::volume_snapshot_needs_fsfreeze>.
(The base plugin returns 0, which is correct only for raw VM disks that the
guest OS quiesces itself.)

=cut

sub volume_snapshot_needs_fsfreeze {
    return 1;
}

1;
