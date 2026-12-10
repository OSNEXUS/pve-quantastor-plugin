package PVE::Storage::QuantaStor::FCManager;

use strict;
use warnings;
use Carp qw(croak);
use Cwd qw(abs_path);
use IO::Select;
use Time::HiRes qw(time);

our $VERSION = '1.3.0';

sub _reset_caches { }

sub _validate_wwid {
    my ($wwid, $caller) = @_;
    croak "$caller: wwid is required" unless defined $wwid && length $wwid;
    my ($full, $naa) = $wwid =~ /^(3([0-9a-fA-F]{16,32}))$/
        or croak "$caller: invalid FC wwid '$wwid'";
    return (lc $full, lc $naa);
}

sub _readdir_matching {
    my ($dir, $re) = @_;
    opendir my $dh, $dir or return ();
    my @hits = sort grep { $_ =~ $re } readdir($dh);
    closedir $dh;
    return map { "$dir/$_" } @hits;
}

=head1 NAME

PVE::Storage::QuantaStor::FCManager - Fibre Channel initiator lifecycle for QuantaStor volumes

=head1 SYNOPSIS

    my $fc = PVE::Storage::QuantaStor::FCManager->new();

    my @wwpns = $fc->initiator_ids();          # local HBA port WWPNs
    $fc->attach($vol);                          # rescan HBAs so the masked LUN appears
    $fc->wait_for_attached($vol);
    my $dev = $fc->volume_device_path($vol);    # /dev/disk/by-id/... (multipath-aware)
    $fc->detach($vol);                          # drop the SCSI devices for this LUN
    $fc->wait_for_detached($vol);

=head1 DESCRIPTION

Peer of L<PVE::Storage::QuantaStor::ISCSIManager> for hosts that reach the
appliance over Fibre Channel. It implements the same transport contract the
plugin consumes (C<initiator_ids>, C<attach>, C<detach>, C<is_attached>,
C<wait_for_attached>, C<wait_for_detached>, C<volume_device_path>,
C<rescan_volume>, C<is_exported>), so C<Custom/QuantaStor.pm> never branches on
the transport itself.

Fibre Channel has no login step. Once QuantaStor masks a volume to this host's
WWPNs, the LUN becomes visible after a SCSI bus rescan on each HBA; detaching
means deleting the resulting SCSI devices (and flushing the multipath map when
one exists). The fabric zoning that lets the HBAs see the appliance's target
ports is an out-of-band prerequisite this module cannot manage.

=head2 Device identity

QuantaStor programs the SCST device with an NAA identifier derived from the
volume's C<deviceDescriptor> (24 hex characters): C<62000000> followed by the
descriptor. Linux exposes that as WWID C<3> + lowercase NAA, so the LUN is
resolved through C</dev/disk/by-id/>:

    dm-uuid-mpath-3<naa>   when multipathd has claimed the paths
    scsi-3<naa>            single path

Both are stable across reboots and independent of the LUN number or the
C</dev/sdX> assignment.

What has been validated on FC hardware is listed in docs/limitations.md.

=cut

# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------

=head2 new(%args)

All arguments are optional.

=over

=item logger

Coderef C<($level, $message)>. Defaults to no-op.

=item _run_cmd

Coderef for running system commands (multipath tools). Receives a flat list of
args, returns combined output, dies on failure. Defaults to
C<PVE::Tools::run_command> with an C<IPC::Open3> fallback.

=item _sysfs_root, _dev_root

Roots for C</sys> and C</dev>. Tests point these at temp directories holding
fixture trees instead of the live kernel view.

=item _path_exists, _sleep, _read_file, _write_file

Filesystem and timing primitives, injectable for tests.

=back

=cut

sub new {
    my ($class, %args) = @_;

    my $self = {
        logger       => $args{logger}       // sub {},
        _run_cmd     => $args{_run_cmd},
        _sysfs_root  => $args{_sysfs_root}  // '/sys',
        _dev_root    => $args{_dev_root}    // '/dev',
        _path_exists => $args{_path_exists} // sub { -e $_[0] },
        _sleep       => $args{_sleep}       // sub { Time::HiRes::sleep($_[0]) },
        _time        => $args{_time}        // sub { time() },
        _read_file   => $args{_read_file}   // \&_default_read_file,
        _write_file  => $args{_write_file}  // \&_default_write_file,
    };

    return bless $self, $class;
}

# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------

sub _run {
    my ($self, @cmd) = @_;
    return $self->{_run_cmd}->(@cmd) if $self->{_run_cmd};
    return _default_run(@cmd);
}

sub _default_run {
    my (@cmd) = @_;

    if (eval { require PVE::Tools; 1 }) {
        my $output = '';
        PVE::Tools::run_command(
            \@cmd,
            outfunc => sub { $output .= "$_[0]\n" },
            errfunc => sub { $output .= "$_[0]\n" },
        );
        return $output;
    }

    require IPC::Open3;
    require Symbol;
    croak "_default_run: command must be a non-empty list" unless @cmd;
    my $err_fh = Symbol::gensym();
    my ($out, $in);
    my $pid = IPC::Open3::open3($in, $out, $err_fh, @cmd)
        or croak "Cannot exec '@cmd': $!";
    close $in;
    my ($output, $errors) = ('', '');
    my $sel = IO::Select->new($out, $err_fh);
    while (my @ready = $sel->can_read()) {
        for my $fh (@ready) {
            my $buf = '';
            my $n = sysread($fh, $buf, 8192);
            if (!defined $n || $n == 0) {
                $sel->remove($fh);
                close $fh;
            } elsif ($fh == $out) {
                $output .= $buf;
            } else {
                $errors .= $buf;
            }
        }
    }
    waitpid $pid, 0;
    my $status = $?;
    if ($status != 0) {
        my $sig = $status & 127;
        my $rc  = $status >> 8;
        my $why = $sig ? "signal=$sig" : "rc=$rc";
        croak sprintf("Command failed (%s): %s\nOutput: %s",
            $why, join(' ', @cmd), $output . $errors);
    }
    return $output . $errors;
}

sub _default_read_file {
    my ($path) = @_;
    open my $fh, '<', $path or croak "Cannot open '$path': $!";
    my $content = do { local $/; <$fh> };
    close $fh;
    $content //= '';
    $content =~ s/\s+\z//;
    return $content;
}

sub _default_write_file {
    my ($path, $content) = @_;
    open my $fh, '>', $path or croak "Cannot write '$path': $!";
    print $fh $content;
    close $fh or croak "Cannot write '$path': $!";
    return 1;
}

sub _read  { my ($self, $p) = @_;      return $self->{_read_file}->($p) }
sub _write { my ($self, $p, $c) = @_;  return $self->{_write_file}->($p, $c) }

# ---------------------------------------------------------------------------
# Initiator identity
# ---------------------------------------------------------------------------

=head2 normalize_wwpn($raw)

Class method. Reduces any WWPN spelling (C<0x21000024ff0a0b0c>,
C<21:00:00:24:ff:0a:0b:0c>, upper case) to the 16 lowercase hex characters
QuantaStor stores for a host initiator. Dies if the result is not a WWPN.

=cut

sub normalize_wwpn {
    my ($class, $raw) = @_;
    croak "normalize_wwpn: value is required" unless defined $raw && length $raw;

    (my $w = lc $raw) =~ s/^\s+|\s+$//g;
    $w =~ s/^0x//;
    $w =~ s/[^0-9a-f]//g;
    croak "normalize_wwpn: '$raw' is not a 16-digit WWPN" unless $w =~ /^[0-9a-f]{16}$/;
    return $w;
}

=head2 initiator_ids()

Returns the WWPNs of every online-capable FC HBA port on this host, read from
C</sys/class/fc_host/hostN/port_name>. Dies if the host has no FC HBA — an
FC storage on a node without one cannot work, and a silent empty list would
register a host with no initiators.

=cut

sub initiator_ids {
    my ($self) = @_;

    my (@all, %seen);
    for my $host ($self->_fc_hosts()) {
        my $raw = eval { $self->_read("$host/port_name") };
        next unless defined $raw && length $raw;
        my $w = eval { __PACKAGE__->normalize_wwpn($raw) };
        next unless defined $w && $w ne '0000000000000000';
        next if $seen{$w}++;
        push @all, $w;
    }

    croak "FCManager: no Fibre Channel HBA found under $self->{_sysfs_root}/class/fc_host "
        . "— this node cannot use an FC QuantaStor storage" unless @all;

    return sort @all;
}

=head2 initiator_id()

The first WWPN — the identity the plugin registers the host under and uses for
ACL calls. Every other local WWPN is added to the same host object.

=cut

sub initiator_id {
    my ($self) = @_;
    my @ids = $self->initiator_ids();
    return $ids[0];
}

# Directories under /sys/class/fc_host, sorted for deterministic behaviour.
sub _fc_hosts {
    my ($self) = @_;
    return _readdir_matching("$self->{_sysfs_root}/class/fc_host", qr/^host\d+$/);
}

# ---------------------------------------------------------------------------
# Volume identity
# ---------------------------------------------------------------------------

=head2 is_exported($vol)

True when the volume object carries the identity needed to find it on the
SCSI bus (a 24-character C<deviceDescriptor>).

=cut

sub is_exported {
    my ($self, $vol) = @_;
    my $d = $vol->{deviceDescriptor};
    return (defined $d && $d =~ /^[0-9a-fA-F]{24}$/) ? 1 : 0;
}

=head2 wwid($vol)

Linux WWID of the volume's LUN: C<3> + lowercase NAA. Dies when the volume has
no usable device descriptor. Capture untaints for perl -T (vzdump).

=cut

sub wwid {
    my ($self, $vol) = @_;
    my $d = $vol->{deviceDescriptor};
    croak "FCManager: volume '" . ($vol->{name} // '?') . "' has no 24-character "
        . "deviceDescriptor — cannot derive its SCSI identifier"
        unless defined $d && $d =~ /^([0-9a-fA-F]{24})$/;
    my $hex = $1;
    return '3' . lc("62000000$hex");
}

# Candidate by-id paths, multipath first.
sub _candidate_paths {
    my ($self, $vol) = @_;
    my $wwid = $self->wwid($vol);
    my $byid = "$self->{_dev_root}/disk/by-id";
    return ("$byid/dm-uuid-mpath-$wwid", "$byid/scsi-$wwid");
}

# Verify that a by-id path exists and, when it is a real symlink, resolve it
# through any intermediate symlinks and positively verify its sysfs identity
# matches $wwid (failing closed on dangling, unrecognized, unreadable, or
# mismatched targets).
sub _byid_target_valid {
    my ($self, $wwid, $path) = @_;
    return 0 unless $self->{_path_exists}->($path);
    if (-l $path) {
        my $resolved = abs_path($path);
        if (!defined $resolved) {
            $self->{logger}->(warning =>
                "FCManager: '$path' symlink target could not be resolved — rejecting");
            return 0;
        }
        if ($resolved =~ m{(?:^|/)(dm-\d+)$}) {
            my $dm = $1;
            my $dm_uuid = eval { $self->_read("$self->{_sysfs_root}/block/$dm/dm/uuid") };
            if (!defined $dm_uuid || !length $dm_uuid || lc($dm_uuid) ne 'mpath-' . lc($wwid)) {
                $self->{logger}->(warning =>
                    "FCManager: '$path' resolves to $dm (" . ($dm_uuid // 'unreadable')
                    . "), expected mpath-$wwid — rejecting unverified map");
                return 0;
            }
        } elsif ($resolved =~ m{(?:^|/)(sd[a-z]+)$}) {
            my $sd = $1;
            my (undef, $naa) = _validate_wwid($wwid, '_byid_target_valid');
            my $sd_wwid = eval { $self->_read("$self->{_sysfs_root}/block/$sd/device/wwid") };
            if (!defined $sd_wwid || !length $sd_wwid || lc($sd_wwid) ne "naa.$naa") {
                $self->{logger}->(warning =>
                    "FCManager: '$path' resolves to $sd (" . ($sd_wwid // 'unreadable')
                    . "), expected naa.$naa — rejecting unverified device");
                return 0;
            }
        } else {
            $self->{logger}->(warning =>
                "FCManager: '$path' resolves to unrecognized target '$resolved' — rejecting");
            return 0;
        }
    }
    return 1;
}

=head2 volume_device_path($vol)

Returns the stable C</dev/disk/by-id/> path for the volume: the multipath map
when it exists and positively matches the volume's WWID, else the single-path
SCSI link (verified when it is a symlink). When neither exists yet (LUN not
attached) the single-path link name is returned so callers have a concrete path
to report.

=cut

sub volume_device_path {
    my ($self, $vol) = @_;
    my $wwid = $self->wwid($vol);
    my ($mpath, $single) = $self->_candidate_paths($vol);
    return $mpath if $self->_byid_target_valid($wwid, $mpath);
    if ($self->{_path_exists}->($mpath) || -l $mpath) {
        croak "FCManager: multipath link '$mpath' failed sysfs WWID verification — refusing to return unverified device path";
    }
    return $single if $self->_byid_target_valid($wwid, $single);
    if ($self->{_path_exists}->($single) || -l $single) {
        croak "FCManager: SCSI link '$single' failed sysfs WWID verification — refusing to return unverified device path";
    }
    return $single;
}

=head2 is_attached($vol)

True when a positively verified by-id link for the volume's WWID exists.

=cut

sub is_attached {
    my ($self, $vol) = @_;
    my $wwid = $self->wwid($vol);
    my ($mpath, $single) = $self->_candidate_paths($vol);
    return 1 if $self->_byid_target_valid($wwid, $mpath);
    return 1 if $self->_byid_target_valid($wwid, $single);
    return 0;
}

# ---------------------------------------------------------------------------
# Attach / detach
# ---------------------------------------------------------------------------

=head2 attach($vol)

Makes the LUN visible: issues a wildcard SCSI scan on every FC HBA. Safe to
repeat — a rescan of an already-present LUN is a no-op for the kernel.

=cut

sub attach {
    my ($self, $vol) = @_;
    my $wwid = $self->wwid($vol);

    return 1 if $self->is_attached($vol);

    $self->{logger}->(info => "FCManager: rescanning FC HBAs for LUN $wwid");
    croak "FCManager: no FC HBA could be rescanned" unless $self->_scan_hosts();
    return 1;
}

# Wildcard SCSI scan on every FC HBA; returns how many were scanned.
sub _scan_hosts {
    my ($self) = @_;
    my $scanned = 0;
    for my $host ($self->_fc_hosts()) {
        my ($n) = $host =~ m{/host(\d+)$};
        next unless defined $n;
        my $scan = "$self->{_sysfs_root}/class/scsi_host/host$n/scan";
        eval { $self->_write($scan, "- - -"); $scanned++ };
        $self->{logger}->(warning => "FCManager: scan of host$n failed: $@") if $@;
    }
    return $scanned;
}

# Online FC target ports this host is logged in to; each presents every LUN.
sub _target_ports {
    my ($self) = @_;
    my $n = 0;
    for my $rp (_readdir_matching("$self->{_sysfs_root}/class/fc_remote_ports", qr/^rport-/)) {
        my $roles = eval { $self->_read("$rp/roles") } // '';
        my $state = eval { $self->_read("$rp/port_state") } // '';
        $n++ if $roles =~ /FCP Target/ && $state =~ /Online/;
    }
    return $n;
}

=head2 add_map($wwid, $max_wait)

Whitelists C<$wwid> and builds its multipath map, then waits (default 30 s)
until the map exists (with verified C<dm/uuid>) and the LUN has a path through
every online target port. Uses fast sub-second backoff and O(paths) dm-slave
lookup when already complete; on multi-array hosts where unrelated SAN target
ports inflate the online rport count, waits through a full 5 s HBA rescan plus
a 2 s settle window with at least 2 unchanged paths before proceeding.

=cut

sub add_map {
    my ($self, $wwid, $max_wait) = @_;
    ($wwid) = _validate_wwid($wwid, 'add_map');
    $max_wait //= 30;

    my $path = "$self->{_dev_root}/disk/by-id/dm-uuid-mpath-$wwid";
    my $want = $self->_target_ports();

    # Fast path: valid map already exists with full expected path count -> zero forks!
    if ($self->_byid_target_valid($wwid, $path)) {
        my $have_now = () = $self->_paths_for($wwid);
        return 1 if ($want > 0 && $have_now >= $want)
                 || ($want == 0 && $have_now >= 1);
    }

    eval { $self->_run('multipath', '-a', $wwid) };   # "already in wwids" is fine

    my @backoff = (0.1, 0.2, 0.4, 0.8, 1.0);
    my $idx = 0;
    my $elapsed = 0;
    my $next_mp = 0;
    my $rescan_done_at;
    my $count_at_rescan;
    my $settle_since;

    while ($elapsed < $max_wait) {
        if ($elapsed >= $next_mp) {
            if ($elapsed > 0) {
                $self->_scan_hosts();
                $rescan_done_at = $elapsed unless defined $rescan_done_at;
            }
            eval { $self->_run('multipath', $wwid) };
            $next_mp = $elapsed + 5;
        }

        my $map_up = $self->_byid_target_valid($wwid, $path);
        # While waiting for missing paths, scan all sd* devices (not just dm
        # slaves) so newly discovered paths not yet claimed by multipathd count.
        my $have   = $map_up ? scalar($self->_paths_for($wwid, full_scan => 1)) : 0;

        if ($map_up && (($want > 0 && $have >= $want) || ($want == 0 && $have >= 1))) {
            return 1;
        }

        # On multi-array hosts (where unrelated SAN arrays inflate _target_ports),
        # only allow plateau exit AFTER a full 5-second HBA rescan cycle PLUS a
        # full 2-second settle window starting from the first/latest observation
        # of >= 2 paths, and never cache reduced counts across other LUNs.
        if ($map_up && $have >= 2 && defined $rescan_done_at) {
            if (!defined $count_at_rescan || $have != $count_at_rescan) {
                $count_at_rescan = $have;
                $settle_since    = $elapsed;
            } elsif ($elapsed - $settle_since >= 2.0) {
                $self->{logger}->(warning => "FCManager: LUN $wwid has $have of $want paths after rescan settle; "
                    . "proceeding with $have active paths");
                return 1;
            }
        } else {
            $count_at_rescan = undef;
            $settle_since    = undef;
        }

        my $step = $backoff[$idx];
        $idx++ if $idx < $#backoff;
        my $rem = $max_wait - $elapsed;
        $step = $rem if $step > $rem;
        $self->{_sleep}->($step);
        $elapsed += $step;
    }

    my $have = () = $self->_paths_for($wwid, full_scan => 1);
    unless ($self->_byid_target_valid($wwid, $path)) {
        $self->{logger}->(warning => "FCManager: timeout waiting for multipath map '$path'");
        return 0;
    }
    if ($have < $want) {
        $self->{logger}->(warning => "FCManager: LUN $wwid has $have of $want paths after ${max_wait}s; "
            . "check zoning and that every target port has the LUN mapped");
    }
    return 1;
}

=head2 wait_for_attached($vol, $max_wait)

Polls for the by-id link (default 30 s, sub-second exponential backoff).
Returns 1 when it appears, 0 on timeout.

=cut

sub wait_for_attached {
    my ($self, $vol, $max_wait) = @_;
    $max_wait //= 30;
    my @backoff = (0.05, 0.1, 0.2, 0.4, 0.8, 1.0);
    my $idx = 0;
    my $elapsed = 0;
    while ($elapsed < $max_wait) {
        return 1 if $self->is_attached($vol);
        my $step = $backoff[$idx];
        $idx++ if $idx < $#backoff;
        my $rem = $max_wait - $elapsed;
        $step = $rem if $step > $rem;
        $self->{_sleep}->($step);
        $elapsed += $step;
    }
    return 1 if $self->is_attached($vol);
    $self->{logger}->(warning =>
        "FCManager: timeout waiting for device of LUN " . $self->wwid($vol));
    return 0;
}

# Fast O(paths) lookup via /sys/block/<dm-N>/slaves/* (verifying dm/uuid
# matches mpath-$wwid) for read-only readiness checks; destructive operations
# (detach, wait_for_detached) and missing-path waits pass full_scan => 1 to
# enumerate and WWID-verify every /sys/block/sd* device.
sub _paths_for {
    my ($self, $wwid, %opts) = @_;
    my ($clean_wwid, $naa) = _validate_wwid($wwid, '_paths_for');
    my $expected_wwid = "naa.$naa";

    # O(paths) fast path: follow /dev/disk/by-id/dm-uuid-mpath-$wwid -> dm-N,
    # verify dm/uuid matches mpath-$clean_wwid, and verify each slave's WWID.
    if (!$opts{full_scan}) {
        my $byid = "$self->{_dev_root}/disk/by-id/dm-uuid-mpath-$clean_wwid";
        if (-l $byid) {
            my $target = readlink($byid);
            if (defined $target && $target =~ m{(?:^|/)(dm-\d+)$}) {
                my $dm = $1;
                my $dm_uuid = eval { $self->_read("$self->{_sysfs_root}/block/$dm/dm/uuid") };
                if (defined $dm_uuid && lc($dm_uuid) eq "mpath-$clean_wwid") {
                    my $slaves_dir = "$self->{_sysfs_root}/block/$dm/slaves";
                    if (-d $slaves_dir) {
                        my @slaves = _readdir_matching($slaves_dir, qr/^sd[a-z]+$/);
                        if (@slaves) {
                            my @sd;
                            for my $sp (@slaves) {
                                if ($sp =~ m{/([^/]+)$}) {
                                    my $sd_name = $1;
                                    my $blk = "$self->{_sysfs_root}/block/$sd_name";
                                    my $w = eval { $self->_read("$blk/device/wwid") };
                                    if (defined $w && lc($w) eq $expected_wwid
                                        && index($blk, "$self->{_sysfs_root}/block/") == 0
                                        && $blk =~ m{^(.*/block/sd[a-z]+)$})
                                    {
                                        push @sd, $1;
                                    }
                                }
                            }
                            return @sd if @sd;
                        }
                    }
                }
            }
        }
    }

    my @sd;
    for my $blk (_readdir_matching("$self->{_sysfs_root}/block", qr/^sd[a-z]+$/)) {
        my $w = eval { $self->_read("$blk/device/wwid") };
        next unless defined $w;
        $w = lc $w;
        # Exact NAA equality (never unanchored suffix match) + strict untaint
        # for perl -T (vzdump). Check prefix outside the regex so a tainted
        # _sysfs_root does not re-taint $1.
        if ($w eq $expected_wwid
            && index($blk, "$self->{_sysfs_root}/block/") == 0
            && $blk =~ m{^(.*/block/sd[a-z]+)$})
        {
            push @sd, $1;
        }
    }
    return @sd;
}

=head2 detach($vol)

Releases the LUN on this host: flushes the multipath map (if any) and deletes
every SCSI device that reports the volume's WWID. Refuses to delete underlying
SCSI paths if C<multipath -f> fails (e.g. device still open/EBUSY) so an active
multipath map is never left with zero paths. Returns 1 if anything was removed,
0 otherwise.

=cut

# Return untainted dm-* holder device names under $blk/holders for the given
# SCSI block directories (safe under perl -T).
sub _holders_for_paths {
    my ($self, @sd) = @_;
    my (%seen, @holders);
    for my $blk (@sd) {
        my $hdir = "$blk/holders";
        next unless -d $hdir;
        opendir my $dh, $hdir or next;
        for my $entry (sort readdir($dh)) {
            next unless $entry =~ /^(dm-\d+)$/;
            my $dm = $1;
            push @holders, $dm unless $seen{$dm}++;
        }
        closedir $dh;
    }
    return @holders;
}

# Return untainted dm-* device names under sysfs/block whose dm/uuid matches
# mpath-$wwid (catches zero-path maps even when udev by-id links are absent).
sub _dm_maps_for_wwid {
    my ($self, $wwid) = @_;
    my $want = 'mpath-' . lc($wwid);
    my $bdir = "$self->{_sysfs_root}/block";
    return () unless -d $bdir;
    opendir my $dh, $bdir or return ();
    my @maps;
    for my $entry (sort readdir($dh)) {
        next unless $entry =~ /^(dm-\d+)$/;
        my $dm = $1;
        my $uuid = eval { $self->_read("$bdir/$dm/dm/uuid") };
        push @maps, $dm if defined $uuid && lc($uuid) eq $want;
    }
    closedir $dh;
    return @maps;
}

sub detach {
    my ($self, $vol) = @_;
    my $wwid = $self->wwid($vol);

    # Always scan all sd* devices and verify WWIDs before deleting so unclaimed
    # paths are not leaked and stale symlinks can never delete a wrong LUN.
    my @sd = $self->_paths_for($wwid, full_scan => 1);
    my $had_map = $self->{_path_exists}->("$self->{_dev_root}/disk/by-id/dm-uuid-mpath-$wwid");
    my @holders = $self->_holders_for_paths(@sd);
    my @dm_maps = $self->_dm_maps_for_wwid($wwid);
    return 0 unless @sd || $had_map || @holders || @dm_maps;

    $self->{logger}->(info => "FCManager: detaching LUN $wwid (" . scalar(@sd) . " path(s))");

    my $want_dm_uuid = 'mpath-' . lc($wwid);
    for my $dm (@holders) {
        my $dm_uuid = eval { $self->_read("$self->{_sysfs_root}/block/$dm/dm/uuid") };
        if (!defined $dm_uuid || !length $dm_uuid || lc($dm_uuid) ne $want_dm_uuid) {
            croak "FCManager: SCSI path for $wwid is held by unverified/foreign device $dm ("
                . ($dm_uuid // 'unreadable') . ") — refusing to delete paths";
        }
    }

    if ($had_map || @holders || @dm_maps) {
        eval { $self->_run('multipath', '-f', $wwid) };
        if (my $err = $@) {
            # Never delete underlying sdX devices beneath an active dm map:
            # doing so causes guest I/O errors and leaves a 0-path zombie map.
            croak "FCManager: multipath flush of $wwid failed (still in use?) — refusing to delete paths: $err";
        }
    }
    my @remaining_holders = $self->_holders_for_paths(@sd);
    my @remaining_maps    = $self->_dm_maps_for_wwid($wwid);
    if (@remaining_holders || @remaining_maps) {
        my %all = map { $_ => 1 } (@remaining_holders, @remaining_maps);
        croak "FCManager: multipath map/holder(s) (" . join(', ', sort keys %all)
            . ") still present on $wwid after flush — refusing to delete paths";
    }
    for my $blk (@sd) {
        eval { $self->_write("$blk/device/delete", "1") };
        $self->{logger}->(warning => "FCManager: delete of $blk failed: $@") if $@;
    }
    return 1;
}

=head2 wait_for_detached($vol, $max_wait)

Polls until no SCSI device or by-id link for the WWID remains (default 60 s,
sub-second exponential backoff). Returns 1 when gone, 0 on timeout.

=cut

sub wait_for_detached {
    my ($self, $vol, $max_wait) = @_;
    $max_wait //= 60;
    my $wwid = $self->wwid($vol);
    my @backoff = (0.05, 0.1, 0.2, 0.4, 0.8, 1.0, 2.0);
    my $idx = 0;
    my $elapsed = 0;
    while ($elapsed < $max_wait) {
        return 1 if !$self->is_attached($vol) && !$self->_paths_for($wwid, full_scan => 1);
        my $step = $backoff[$idx];
        $idx++ if $idx < $#backoff;
        my $rem = $max_wait - $elapsed;
        $step = $rem if $step > $rem;
        $self->{_sleep}->($step);
        $elapsed += $step;
    }
    return 1 if !$self->is_attached($vol) && !$self->_paths_for($wwid, full_scan => 1);
    $self->{logger}->(warning => "FCManager: timeout waiting for LUN $wwid to detach");
    return 0;
}

=head2 rescan_volume($vol)

Refreshes the kernel's view of the LUN size after an appliance-side resize:
rescans each SCSI path and asks multipathd to resize the map when one exists.
Returns 1 on success, 0 when the LUN is not attached (no-op) or resize fails.

=cut

sub rescan_volume {
    my ($self, $vol) = @_;
    my $wwid = $self->wwid($vol);

    # Full scan so any newly discovered path with matching WWID that has not
    # yet joined the multipath map also gets its geometry refreshed.
    my @sd = $self->_paths_for($wwid, full_scan => 1);
    return 0 unless @sd;

    $self->{logger}->(info => "FCManager: rescanning LUN $wwid geometry");
    my $ok = 1;
    for my $blk (@sd) {
        eval { $self->_write("$blk/device/rescan", "1") };
        if ($@) { $self->{logger}->(warning => "FCManager: rescan of $blk failed: $@"); $ok = 0 }
    }
    if ($self->{_path_exists}->("$self->{_dev_root}/disk/by-id/dm-uuid-mpath-$wwid")) {
        my $out = eval { $self->_run('multipathd', 'resize', 'map', $wwid) };
        if ($@) {
            $self->{logger}->(warning => "FCManager: multipathd resize of $wwid failed: $@");
            $ok = 0;
        } elsif (defined $out && $out =~ /^\s*(?:fail|timeout)\b/mi) {
            $self->{logger}->(warning => "FCManager: multipathd resize of $wwid returned: $out");
            $ok = 0;
        }
    }
    return $ok;
}

=head2 transport_name()

Returns C<fc>.

=cut

sub transport_name { return 'fc' }

=head2 missing_device_hint()

Text appended to the plugin's "device did not appear" error.

=cut

sub missing_device_hint {
    return "check fabric zoning between this host's HBAs and the appliance's FC "
         . "target ports, and that the target ports are enabled on the appliance";
}

1;
