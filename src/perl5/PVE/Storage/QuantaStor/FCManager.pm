package PVE::Storage::QuantaStor::FCManager;

use strict;
use warnings;
use Carp qw(croak);
use Cwd qw(abs_path);
use Fcntl qw(O_CREAT O_EXCL O_WRONLY);
use IO::Select;
use PVE::Storage::QuantaStor::TaskAbort qw($TASK_ABORT);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);

sub _validate_wwid {
    my ($wwid, $caller) = @_;
    croak "$caller: wwid is required" unless defined $wwid && length $wwid;
    my ($full, $naa) = $wwid =~ /^(3([0-9a-fA-F]{16,32}))$/
        or croak "$caller: invalid FC wwid '$wwid'";
    return (lc $full, lc $naa);
}

our $VERSION = '1.2.0';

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

=item _state_dir

Node-local directory for settled map observations (C</run/pve-storage-quantastor>).

=item _path_exists, _sleep, _time, _read_file, _write_file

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
        _state_dir   => $args{_state_dir}   // '/run/pve-storage-quantastor',
        _path_exists => $args{_path_exists} // sub { -e $_[0] },
        _sleep       => $args{_sleep}       // \&Time::HiRes::sleep,
        _time        => $args{_time}        // sub { clock_gettime(CLOCK_MONOTONIC) },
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
    die $@ if $@ =~ $TASK_ABORT;

    require IPC::Open3;
    require Symbol;
    my $err_fh = Symbol::gensym();
    my ($out, $in);
    my $pid = IPC::Open3::open3($in, $out, $err_fh, @cmd)
        or croak "Cannot exec '@cmd': $!";
    close $in;

    my ($output, $errors) = ('', '');
    my $sel = IO::Select->new($out, $err_fh);
    while (my @ready = $sel->can_read) {
        for my $fh (@ready) {
            my $buf = '';
            my $n = sysread($fh, $buf, 8192);
            if (!defined $n || $n == 0) {
                $sel->remove($fh);
                next;
            }
            if ($fh == $out) {
                $output .= $buf;
            } else {
                $errors .= $buf;
            }
        }
    }
    close $out;
    close $err_fh;
    waitpid $pid, 0;
    my $status = $?;
    my $sig = $status & 127;
    my $rc  = $status >> 8;
    if ($sig) {
        croak sprintf("Command killed by signal %d: %s\nOutput: %s",
            $sig, join(' ', @cmd), $output . $errors);
    }
    croak sprintf("Command failed (rc=%d): %s\nOutput: %s",
        $rc, join(' ', @cmd), $output . $errors)
        if $rc != 0;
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

    my %wwpns;
    for my $host ($self->_fc_hosts()) {
        my $raw = eval { $self->_read("$host/port_name") };
        die $@ if $@ =~ $TASK_ABORT;
        next unless defined $raw && length $raw;
        my $w = eval { __PACKAGE__->normalize_wwpn($raw) };
        die $@ if $@ =~ $TASK_ABORT;
        $wwpns{$w} = 1 if defined $w && $w ne '0000000000000000';
    }

    croak "FCManager: no Fibre Channel HBA found under $self->{_sysfs_root}/class/fc_host "
        . "— this node cannot use an FC QuantaStor storage" unless %wwpns;

    return sort keys %wwpns;
}

=head2 initiator_id()

The first WWPN. Host registration prefers an already registered WWPN when
one exists, and adds the other local ports to the same host object.

=cut

sub initiator_id {
    my ($self) = @_;
    my @ids = $self->initiator_ids();
    return $ids[0];
}

# Directories under /sys/class/fc_host, sorted for deterministic behaviour.
sub _fc_hosts {
    my ($self) = @_;
    my @dirs = sort glob("$self->{_sysfs_root}/class/fc_host/host*");
    return @dirs;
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
no usable device descriptor.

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
            die $@ if $@ =~ $TASK_ABORT;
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
            die $@ if $@ =~ $TASK_ABORT;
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
SCSI link. When neither exists yet (LUN not attached) the single-path link is
returned so callers have a concrete name to report.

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
    my $start = $self->{_time}->();
    croak "FCManager: no FC HBA could be rescanned" unless $self->_scan_hosts();
    $self->{_scan_cost} = $self->{_time}->() - $start;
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
        die $@ if $@ =~ $TASK_ABORT;
        $self->{logger}->(warning => "FCManager: scan of host$n failed: $@") if $@;
    }
    return $scanned;
}

# Inspect LUNs under the rport's SCSI target, not just the LUN being
# activated. An empty target may be a standby awaiting its first ACL.
sub _target_ports {
    my ($self, $wwid, $blocked) = @_;
    my $expected = 'naa.' . substr($wwid, 1);
    my @ports;
    for my $rp (glob("$self->{_sysfs_root}/class/fc_remote_ports/rport-*")) {
        my $roles = eval { $self->_read("$rp/roles") } // '';
        die $@ if $@ =~ $TASK_ABORT;
        my $state = eval { $self->_read("$rp/port_state") } // '';
        die $@ if $@ =~ $TASK_ABORT;
        # Blocked ports can recover before dev_loss_tmo removes them.
        next unless $roles =~ /FCP Target/ && $state =~ /^(?:Online|Marginal|Blocked)$/;

        # During discovery the directory may precede its attributes. Exclude
        # only identified foreign targets, never an empty or unreadable one.
        my $foreign = 0;
        for my $lun (glob("$rp/device/target*/*:*:*:*")) {
            my $id = lc(eval { $self->_read("$lun/wwid") } // '');
            die $@ if $@ =~ $TASK_ABORT;
            unless ($id eq $expected || $id =~ /^naa\.62000000[0-9a-f]{24}$/) {
                my $vendor = eval { $self->_read("$lun/vendor") } // '';
                die $@ if $@ =~ $TASK_ABORT;
                my $model  = eval { $self->_read("$lun/model") } // '';
                die $@ if $@ =~ $TASK_ABORT;
                if ($vendor ne 'OSNEXUS' || $model ne 'QUANTASTOR') {
                    # Custom inquiry strings alone cannot rule out QuantaStor.
                    $foreign = 1 if $id =~ /^naa\.(?!62000000)[0-9a-f]+$/
                        || $id =~ /^eui\.(?:[0-9a-f]{8}){2,4}$/ || $id =~ /^t10\.\s*\S/;
                    next;
                }
            }
            $foreign = 0;
            last;
        }
        next if $foreign;
        push @ports, $rp;
        $blocked->{$rp} = 1 if $blocked && $state eq 'Blocked';
    }
    return @ports;
}

# Both the dm slave and the target LUN point at the same SCSI device.
sub _scsi_running {
    my ($self, $device) = @_;
    my $state = eval { $self->_read("$device/state") };
    die $@ if $@ =~ $TASK_ABORT;
    return defined $state && $state =~ /^\s*running\s*$/;
}

# Count only paths claimed by this map. Detach and resize still need
# _paths_for to include devices not yet claimed by dm.
sub _map_path_count {
    my ($self, $path, $wwid) = @_;
    return 0 unless -l $path && $self->{_path_exists}->($path);
    my $target = abs_path($path) // return 0;
    my ($dm) = $target =~ m{/(dm-\d+)$} or return 0;
    my $dir = "$self->{_sysfs_root}/block/$dm";
    my $uuid = eval { $self->_read("$dir/dm/uuid") } // '';
    die $@ if $@ =~ $TASK_ABORT;
    return 0 unless lc($uuid) eq "mpath-$wwid";

    my $expected = 'naa.' . substr($wwid, 1);
    my $count = 0;
    for my $slave (glob("$dir/slaves/sd*")) {
        next unless $slave =~ m{/sd[a-z]+$};
        next unless $self->_scsi_running("$slave/device");
        my $id = eval { $self->_read("$slave/device/wwid") } // '';
        die $@ if $@ =~ $TASK_ABORT;
        $count++ if lc($id) eq $expected;
    }
    return $count;
}

# Poll quickly for udev, backing off to the normal interval. Use an absolute
# deadline so time spent rescanning and running multipath counts as well.
sub _poll {
    my ($self, $deadline, $interval, $ready, $next_scan, $step) = @_;
    $step //= 0.1;
    until ($ready->()) {
        my $now = $self->{_time}->();
        return 0 if $now >= $deadline;
        my $wake = $now + $step;
        $wake = $deadline if $wake > $deadline;
        $wake = $$next_scan if $next_scan && defined $$next_scan && $$next_scan < $wake;
        $self->{_sleep}->($wake - $now) if $wake > $now;
        $step *= 2;
        $step = $interval if $step > $interval;
    }
    return 1;
}

# A blocked port may still have stale LUN entries. Record both observations
# so a link recovery or a change in presentation invalidates a saved map.
sub _port_status {
    my ($self, $wwid, $blocked_at_entry, @ports) = @_;
    my $expected = 'naa.' . substr($wwid, 1);
    my $waiting = 0;
    my (@status, @missing);
    for my $rp (@ports) {
        my $name = eval { $self->_read("$rp/port_name") } || (split('/', $rp))[-1];
        die $@ if $@ =~ $TASK_ABORT;
        my $state = eval { $self->_read("$rp/port_state") } // '';
        die $@ if $@ =~ $TASK_ABORT;
        my $present = 'absent';
        for my $lun (glob("$rp/device/target*/*:*:*:*")) {
            my $id = eval { $self->_read("$lun/wwid") } // '';
            die $@ if $@ =~ $TASK_ABORT;
            next unless lc($id) eq $expected;
            $present = eval { $self->_read("$lun/state") } // 'unknown';
            die $@ if $@ =~ $TASK_ABORT;
            last if $present eq 'running';
        }
        push @status, "$name/$state/$present";
        # Do not mistake a link flap during discovery for an unavailable partner.
        delete $blocked_at_entry->{$rp} if $state ne 'Blocked';
        next if $state ne 'Blocked' && $present eq 'running';
        push @missing, $name;
        next if $blocked_at_entry->{$rp};
        $waiting = 1 if $state eq 'Blocked' || $present !~ /^(?:offline|transport-offline|cancel|deleted)$/;
    }
    return ($waiting, join(',', @status), @missing);
}

# PVE creates a new manager for each activation. Remember a settled short
# map across workers, but never reuse the observation after a dm recreation
# (diskseq changes), a path loss, or a change in port status.
sub _map_signature {
    my ($self, $path, $have, $status) = @_;
    my $target = abs_path($path) // return;
    my ($dm) = $target =~ m{/(dm-\d+)$} or return;
    my $seq = eval { $self->_read("$self->{_sysfs_root}/block/$dm/diskseq") };
    die $@ if $@ =~ $TASK_ABORT;
    return unless defined $seq && $seq =~ /^\d+$/;
    return join(':', $seq, $have, $status);
}

# Keep the last complete observation visible to concurrent activations.
sub _save_map_signature {
    my ($stamp, $signature) = @_;
    my $tmp = "$stamp.$$.tmp";
    sysopen my $fh, $tmp, O_WRONLY | O_CREAT | O_EXCL, 0600 or return;
    my $written = print {$fh} $signature;
    unlink $tmp unless close($fh) && $written && rename($tmp, $stamp);
}

sub _warn_short_map {
    my ($self, $wwid, $have, $want, @missing) = @_;
    my %seen;
    my $hint = @missing
        ? 'missing paths through target ports ' . join(', ', grep { !$seen{$_}++ } @missing)
          . '. Check link and device states, zoning and LUN mapping on both controllers.'
        : 'check multipathd';
    $self->{logger}->(warning => "FCManager: LUN $wwid has $have of $want paths; $hint");
}

=head2 add_map($wwid, $max_wait, $first_path)

Wait up to 30 s by default for reachable ports to present this LUN. Ports
already blocked at entry and offline LUNs do not extend the wait. With no
visible targets, warn and return once a path runs. A saved short map gets
one repair scan on reactivation. C<$first_path> skips standby discovery
and saves no observation. Success always requires a running dm slave for this WWID.

=cut

sub add_map {
    my ($self, $wwid, $max_wait, $first_path) = @_;
    ($wwid) = _validate_wwid($wwid, 'add_map');
    $max_wait //= 30;
    my $start = $self->{_time}->();
    my $deadline = $start + $max_wait;
    my $path = "$self->{_dev_root}/disk/by-id/dm-uuid-mpath-$wwid";
    my $stamp = "$self->{_state_dir}/fc-$wwid";
    my %blocked_at_entry;
    my @ports = $first_path ? () : $self->_target_ports($wwid, \%blocked_at_entry);
    my $have = $self->_map_path_count($path, $wwid);
    my $no_ports = "FCManager: no FC target ports found for LUN $wwid; check links and zoning";
    if ($have && $have >= @ports) {
        unlink $stamp if -e $stamp;
        $self->{logger}->(warning => $no_ports) unless @ports || $first_path;
        return 1;
    }
    my ($repair, $status, @missing);
    if (-e $stamp) {
        if ($have && @ports) {
            (undef, $status, @missing) = $self->_port_status($wwid, \%blocked_at_entry, @ports);
            my $signature = $self->_map_signature($path, $have, $status);
            my $saved = eval { $self->_read($stamp) } // '';
            die $@ if $@ =~ $TASK_ABORT;
            $repair = defined $signature && $saved eq $signature;
        }
        unlink $stamp unless $repair;
    }

    my $build = $start;
    unless ($repair) {
        eval { $self->_run('multipath', '-a', $wwid) };   # "already in wwids" is fine
        die $@ if $@ =~ $TASK_ABORT;
        $build = $self->{_time}->();
        eval { $self->_run('multipath', $wwid) } if $build < $deadline;
        die $@ if $@ =~ $TASK_ABORT;
        $status = undef;
    }
    my $built = $self->{_time}->();
    my $scan_cost = ($self->{_scan_cost} // 0) + ($built - $build);
    # Keep five-second slots relative to entry, not to the end of the last
    # rebuild. Leave one poll for dm after the last scan that fits.
    my $last_scan = $deadline - $scan_cost - 1;
    my $next_scan = $repair ? $start : $start + 5;
    $next_scan += 5 while !$repair && $next_scan < $built;
    $next_scan = $last_scan if !$repair && $next_scan + $scan_cost >= $last_scan;
    # Never shrink the expected set when an rport temporarily disappears.
    my $refresh_ports = sub {
        my %blocked;
        my %seen = map { $_ => 1 } (@ports, $self->_target_ports($wwid, \%blocked));
        @ports = sort keys %seen;
        delete $blocked_at_entry{$_} for grep { !$blocked{$_} } keys %blocked_at_entry;
    };
    # Repair rebuilds on the first poll. Give an unclaimed running path the
    # same second to join the map that it gets after a cold rescan.
    my $first_step = $repair && $have + @missing < @ports ? 1 : undef;
    my ($rebuilt_status, $scan_failed);
    my $settled = $self->_poll($deadline, 1, sub {
        my $now = $self->{_time}->();
        my $rebuilt;
        $next_scan = undef if $now + $scan_cost >= $deadline;
        if (defined $next_scan && $now >= $next_scan) {
            $scan_failed = !$self->_scan_hosts();
            $refresh_ports->() unless $first_path;
            $rebuilt = $self->{_time}->() < $deadline && eval { $self->_run('multipath', $wwid); 1 };
            die $@ if $@ =~ $TASK_ABORT;
            $rebuilt_status = $rebuilt && !$scan_failed ? $status : undef;
            $status = undef;
            my $done = $self->{_time}->();
            # An ACL update can stall attach without slowing subsequent scans.
            $scan_cost = $done - $now;
            $last_scan = $deadline - $scan_cost - 1;
            $next_scan += 5 while $next_scan <= $done;
            $next_scan = $last_scan if $next_scan + $scan_cost >= $last_scan;
            $next_scan = undef if $next_scan <= $done;
        }
        my $previous = $have;
        $have = $self->_map_path_count($path, $wwid);
        $rebuilt_status = undef if $previous != $have;
        return 0 unless $have;
        return 1 if $first_path;
        # New targets can come online while udev assembles the map. Refresh
        # before accepting it, but not on every poll of an unchanged short map.
        my $pending = $scan_failed || $rebuilt || (defined $status && $previous == $have);
        return 0 if $pending && $have < @ports;
        $refresh_ports->();
        return 1 if $have >= @ports;
        return 0 if $pending;
        my $waiting;
        ($waiting, $status, @missing) = $self->_port_status($wwid, \%blocked_at_entry, @ports);
        $rebuilt_status = undef if defined $rebuilt_status && $rebuilt_status ne $status;
        return 1 if $repair && defined $rebuilt_status;
        $repair = 0;
        return 0 if $waiting;
        # Give dm time to claim newly discovered paths. A subsequent rebuild
        # with the same short count and presentation has already retried them.
        return $have + @missing == @ports || defined $rebuilt_status;
    }, \$next_scan, $first_step);
    unlink $stamp if (!$settled || $have >= @ports) && -e $stamp;
    $self->{logger}->(warning => $no_ports) unless @ports || $first_path;
    unless ($have && $self->_byid_target_valid($wwid, $path)) {
        $self->{logger}->(warning => "FCManager: timeout waiting for a running path on multipath map '$path'");
        return 0;
    }
    my $want = scalar(@ports);
    if ($have < $want) {
        (undef, $status, @missing) = $self->_port_status($wwid, \%blocked_at_entry, @ports) unless $settled;
        my $retried = defined $rebuilt_status && $rebuilt_status eq $status;
        if (defined $scan_failed && !$scan_failed && ($have + @missing == $want || $retried)) {
            my $signature = $self->_map_signature($path, $have, $status);
            if (defined $signature) {
                mkdir $self->{_state_dir}, 0700 unless -d $self->{_state_dir};
                _save_map_signature($stamp, $signature);
            }
        }
        $self->_warn_short_map($wwid, $have, $want, @missing);
    }
    return 1;
}

=head2 wait_for_attached($vol, $max_wait)

Polls for the by-id link (default 30 s, backing off to 1 s). Returns 1 when it
appears, 0 on timeout.

=cut

sub wait_for_attached {
    my ($self, $vol, $max_wait) = @_;
    $max_wait //= 30;
    return 1 if $self->_poll($self->{_time}->() + $max_wait, 1, sub { $self->is_attached($vol) });
    $self->{logger}->(warning =>
        "FCManager: timeout waiting for device of LUN " . $self->wwid($vol));
    return 0;
}

# /sys/block/sd* entries whose SCSI device reports this WWID.
sub _paths_for {
    my ($self, $wwid) = @_;
    my (undef, $naa) = _validate_wwid($wwid, '_paths_for');
    my $expected_wwid = "naa.$naa";
    my @sd;
    for my $blk (sort glob("$self->{_sysfs_root}/block/sd*")) {
        my $w = eval { $self->_read("$blk/device/wwid") };
        die $@ if $@ =~ $TASK_ABORT;
        next unless defined $w;
        $w = lc $w;
        # Exact NAA equality + strict untaint for perl -T (vzdump). Check
        # prefix outside the regex so a tainted _sysfs_root cannot re-taint $1.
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

# Host LVM can claim a partition before multipath claims the whole disk.
# Only dm-* holders can be the expected map; detach verifies each UUID.
sub _holders_for_paths {
    my ($self, @sd) = @_;
    my @dirs;
    for my $blk (@sd) {
        my ($disk) = $blk =~ m{/(sd[a-z]+)\z};
        push @dirs, "$blk/holders", glob("$blk/${disk}[0-9]*/holders");
    }
    my (%seen, @holders);
    for my $hdir (@dirs) {
        opendir my $dh, $hdir or do {
            next if $!{ENOENT};
            croak "FCManager: cannot inspect $hdir: $! — refusing to delete paths";
        };
        for my $entry (sort readdir($dh)) {
            next if $entry eq '.' || $entry eq '..';
            my ($dm) = $entry =~ /\A(dm-\d+)\z/
                or croak "FCManager: foreign holder $entry in $hdir — refusing to delete paths";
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
        die $@ if $@ =~ $TASK_ABORT;
        push @maps, $dm if defined $uuid && lc($uuid) eq $want;
    }
    closedir $dh;
    return @maps;
}

sub detach {
    my ($self, $vol) = @_;
    my $wwid = $self->wwid($vol);

    my @sd = $self->_paths_for($wwid);
    my $had_map = $self->{_path_exists}->("$self->{_dev_root}/disk/by-id/dm-uuid-mpath-$wwid");
    my @holders = $self->_holders_for_paths(@sd);
    my @dm_maps = $self->_dm_maps_for_wwid($wwid);
    return 0 unless @sd || $had_map || @holders || @dm_maps;

    $self->{logger}->(info => "FCManager: detaching LUN $wwid (" . scalar(@sd) . " path(s))");

    my $refusal = "refusing to delete paths. Check 'dmsetup ls' and the host LVM filter: "
        . "LVM may have activated a guest volume group.";
    my $want_dm_uuid = 'mpath-' . lc($wwid);
    for my $dm (@holders) {
        my $dm_uuid = eval { $self->_read("$self->{_sysfs_root}/block/$dm/dm/uuid") };
        die $@ if $@ =~ $TASK_ABORT;
        if (!defined $dm_uuid || !length $dm_uuid || lc($dm_uuid) ne $want_dm_uuid) {
            croak "FCManager: SCSI path for $wwid is held by unverified/foreign device $dm ("
                . ($dm_uuid // 'unreadable') . ") — $refusal";
        }
    }

    if ($had_map || @holders || @dm_maps) {
        eval { $self->_run('multipath', '-f', $wwid) };
        die $@ if $@ =~ $TASK_ABORT;
        if (my $err = $@) {
            croak "FCManager: multipath flush of $wwid failed (still in use?) — $refusal\n$err";
        }
    }
    my @remaining_holders = $self->_holders_for_paths(@sd);
    my @remaining_maps    = $self->_dm_maps_for_wwid($wwid);
    if (@remaining_holders || @remaining_maps) {
        my %all = map { $_ => 1 } (@remaining_holders, @remaining_maps);
        croak "FCManager: multipath map/holder(s) (" . join(', ', sort keys %all)
            . ") still present on $wwid after flush — $refusal";
    }
    my $stamp = "$self->{_state_dir}/fc-$wwid";
    unlink $stamp if -e $stamp;
    for my $blk (@sd) {
        eval { $self->_write("$blk/device/delete", "1") };
        die $@ if $@ =~ $TASK_ABORT;
        $self->{logger}->(warning => "FCManager: delete of $blk failed: $@") if $@;
    }
    return 1;
}

=head2 wait_for_detached($vol, $max_wait)

Polls until no SCSI device or by-id link for the WWID remains (default 60 s,
backing off to 2 s). Returns 1 when gone, 0 on timeout.

=cut

sub wait_for_detached {
    my ($self, $vol, $max_wait) = @_;
    $max_wait //= 60;
    my $wwid = $self->wwid($vol);
    return 1 if $self->_poll($self->{_time}->() + $max_wait, 2, sub {
        return !$self->is_attached($vol) && !$self->_paths_for($wwid);
    });
    $self->{logger}->(warning => "FCManager: timeout waiting for LUN $wwid to detach");
    return 0;
}

=head2 rescan_volume($vol)

Refreshes the kernel's view of the LUN size after an appliance-side resize:
rescans each SCSI path and asks multipathd to resize the map when one exists.
Returns 1 on success, 0 when the LUN is not attached (no-op).

=cut

sub rescan_volume {
    my ($self, $vol) = @_;
    my $wwid = $self->wwid($vol);

    my @sd = $self->_paths_for($wwid);
    return 0 unless @sd;

    $self->{logger}->(info => "FCManager: rescanning LUN $wwid geometry");
    my $ok = 1;
    for my $blk (@sd) {
        eval { $self->_write("$blk/device/rescan", "1") };
        die $@ if $@ =~ $TASK_ABORT;
        if ($@) { $self->{logger}->(warning => "FCManager: rescan of $blk failed: $@"); $ok = 0 }
    }
    if ($self->{_path_exists}->("$self->{_dev_root}/disk/by-id/dm-uuid-mpath-$wwid")) {
        my $out = eval { $self->_run('multipathd', 'resize', 'map', $wwid) };
        die $@ if $@ =~ $TASK_ABORT;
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
