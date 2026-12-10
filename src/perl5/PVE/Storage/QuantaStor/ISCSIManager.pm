package PVE::Storage::QuantaStor::ISCSIManager;

use strict;
use warnings;
use Carp qw(croak);
use Fcntl qw(F_GETFL F_SETFL O_NONBLOCK);
use IO::Select;
use IO::Socket::IP;
use Scalar::Util qw(refaddr);
use Socket qw(SOL_SOCKET SO_ERROR);
use Time::HiRes qw(time);

our $VERSION = '1.3.0';

# Process-local bounded caches for bulk activation speedup:
#  - Discovery cache (15s TTL): a 20-disk bulk start runs 1 sendtargets instead of 20.
#  - Portal reachability cache (60s positive / 5s negative TTL): unreachable portals
#    are skipped across a bulk multi-disk burst without poisoning recovery after outages.
my %DISCOVERY_CACHE;
my %PORTAL_REACH_CACHE;
my $DISCOVERY_TTL        = 15;
my $PORTAL_REACH_TTL     = 60;
my $PORTAL_REACH_NEG_TTL = 5;

sub _reset_caches {
    %DISCOVERY_CACHE    = ();
    %PORTAL_REACH_CACHE = ();
}

sub _validate_iqn {
    my ($iqn, $caller) = @_;
    croak "$caller: target_iqn is required" unless defined $iqn && length $iqn;
    my ($clean) = $iqn =~ /^([A-Za-z0-9][A-Za-z0-9.:\-_]{1,254})$/
        or croak "$caller: invalid target_iqn '$iqn'";
    return $clean;
}

sub _validate_wwid {
    my ($wwid, $caller) = @_;
    croak "$caller: wwid is required" unless defined $wwid && length $wwid;
    my ($clean) = $wwid =~ /^([A-Za-z0-9][A-Za-z0-9._\-]{0,127})$/
        or croak "$caller: invalid wwid '$wwid'";
    return $clean;
}

sub _validate_portal {
    my ($portal, $caller) = @_;
    croak "$caller: portal is required" unless defined $portal && length $portal;
    my ($clean) = $portal =~ /^([A-Za-z0-9\[\].:%\-]+)$/
        or croak "$caller: invalid portal '$portal'";
    croak "$caller: invalid portal '$portal'" if $clean =~ /^-/;
    return $clean;
}

=head1 NAME

PVE::Storage::QuantaStor::ISCSIManager - iSCSI initiator lifecycle for QuantaStor volumes

=head1 SYNOPSIS

    my $iscsi = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal => '10.0.0.1',
    );

    my $iqn = $iscsi->get_initiator_iqn();
    $iscsi->login('iqn.2009-10.com.osnexus:pool-uuid:vm-100-disk-0');
    my $dev = $iscsi->device_path('iqn.2009-10.com.osnexus:pool-uuid:vm-100-disk-0');
    $iscsi->wait_for_logout('iqn.2009-10.com.osnexus:pool-uuid:vm-100-disk-0');
    $iscsi->logout('iqn.2009-10.com.osnexus:pool-uuid:vm-100-disk-0');

=head1 DESCRIPTION

Manages iscsiadm login/logout/discovery for QuantaStor-exported iSCSI targets.

Device paths are resolved through C</dev/disk/by-path/> (stable across reboots)
rather than ephemeral C</dev/sdX> assignments.

All iscsiadm invocations are routed through an injectable C<_run_cmd> coderef,
allowing the full command path to be mocked in unit tests without touching the
filesystem or spawning real processes.

=cut

# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------

=head2 new(%args)

Required: C<portal> — IP address (or IP:port) of the iSCSI portal.

Optional:

=over

=item logger

Coderef C<($level, $message)>. Defaults to no-op.

=item _run_cmd

Coderef for running system commands. Receives a flat list of args (no shell).
Must return the combined stdout/stderr string on success and die on failure.
Defaults to an implementation that tries C<PVE::Tools::run_command> and falls
back to C<IPC::Open3>.

=item _initiator_file

Path to the initiatorname.iscsi file. Defaults to C</etc/iscsi/initiatorname.iscsi>.
Override in tests to avoid needing the real file.

=back

=cut

sub new {
    my ($class, %args) = @_;

    my $portal = _validate_portal($args{portal}, 'ISCSIManager');

    my $self = {
        portal          => $portal,
        logger          => $args{logger}         // sub {},
        _run_cmd        => $args{_run_cmd},
        _initiator_file => $args{_initiator_file} // '/etc/iscsi/initiatorname.iscsi',
        _wwids_file     => $args{_wwids_file}     // '/etc/multipath/wwids',

        # Coderef receiving a single path string, returning truthy if the path
        # currently exists. Default uses -e on the filesystem; tests inject a
        # stub so they don't touch /dev/disk/by-path.
        _path_exists    => $args{_path_exists}   // sub { -e $_[0] },

        # Coderef receiving a number of seconds (fractional OK) to sleep.
        _sleep          => $args{_sleep}         // sub { Time::HiRes::sleep($_[0]) },

        # Injectable clock for bounded wall-clock wait loops.
        _time           => $args{_time}          // sub { time() },

        # Coderef receiving an 'ip:port' (or '[ipv6]:port') portal, returning
        # truthy if it accepts a TCP connection. Tests inject a stub.
        _portal_reachable       => $args{_portal_reachable},
        _portals_reachable_batch => $args{_portals_reachable_batch},
    };

    return bless $self, $class;
}

sub _cache_tag {
    my ($self) = @_;
    my $run_tag = $self->{_run_cmd} ? refaddr($self->{_run_cmd}) : 'live';
    return "$self->{portal}|$run_tag";
}

# ---------------------------------------------------------------------------
# Internal command runner
# ---------------------------------------------------------------------------

# Runs a command given as a list, returns combined output string.
# Dies on non-zero exit.
sub _run {
    my ($self, @cmd) = @_;

    if ($self->{_run_cmd}) {
        return $self->{_run_cmd}->(@cmd);
    }

    return _default_run(@cmd);
}

sub _default_run {
    my (@cmd) = @_;

    # Prefer PVE::Tools::run_command when available — it handles logging and
    # provides safe exec without a shell.
    if (eval { require PVE::Tools; 1 }) {
        my $output = '';
        PVE::Tools::run_command(
            \@cmd,
            outfunc => sub { $output .= "$_[0]\n" },
            errfunc => sub { $output .= "$_[0]\n" },
        );
        return $output;
    }

    # Fallback: IPC::Open3 for safe exec without shell interpolation.
    require IPC::Open3;
    require Symbol;

    croak "_default_run: command must be a non-empty list" unless @cmd;
    my $err_fh = Symbol::gensym();
    my ($out, $in);
    my $pid = IPC::Open3::open3($in, $out, $err_fh, @cmd)
        or croak "Cannot exec '@cmd': $!";
    close $in;

    # Drain stdout and stderr concurrently via IO::Select to prevent 64 KiB
    # pipe buffer deadlocks.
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

# ---------------------------------------------------------------------------
# Initiator identity
# ---------------------------------------------------------------------------

=head2 get_initiator_iqn()

Reads and returns the local iSCSI initiator IQN from C<initiatorname.iscsi>.
Dies if the file cannot be read or contains no C<InitiatorName> entry.

=cut

sub get_initiator_iqn {
    my ($self) = @_;

    open my $fh, '<', $self->{_initiator_file}
        or croak "Cannot open '$self->{_initiator_file}': $!";

    while (my $line = <$fh>) {
        if ($line =~ /^\s*InitiatorName\s*=\s*([\.\-:\w]+)/) {
            close $fh;
            return $1;
        }
    }
    close $fh;
    croak "No InitiatorName found in '$self->{_initiator_file}'";
}

# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

=head2 discover()

Runs C<iscsiadm -m discovery -t sendtargets -p $portal>.
Returns 1 on success, 0 on failure (non-fatal — the target node record may
already exist from a previous discovery).

=cut

sub discover {
    my ($self) = @_;

    $self->{logger}->(debug => "ISCSIManager: discovery at $self->{portal}");

    eval {
        $self->_run('iscsiadm', '-m', 'discovery',
            '-t', 'sendtargets',
            '-p', $self->{portal});
    };
    if ($@) {
        $self->{logger}->(warning => "ISCSIManager: discovery warning: $@");
        return 0;
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Login / logout
# ---------------------------------------------------------------------------

=head2 login($target_iqn)

Discovers (if needed) and logs in to C<$target_iqn> via the configured portal.
Dies on failure.

=cut

sub login {
    my ($self, $target_iqn) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'login');

    # Idempotent: already logged in means the goal is already achieved.
    return 1 if $self->is_logged_in($target_iqn);

    # Run discovery first so the node record exists.
    $self->discover();

    $self->{logger}->(info => "ISCSIManager: login $target_iqn via $self->{portal}");

    eval {
        $self->_run('iscsiadm', '-m', 'node',
            '--targetname', $target_iqn,
            '--portal',     $self->{portal},
            '--login');
    };
    if ($@) {
        # Exit code 15 (ISCSI_ERR_SESS_EXISTS) means a concurrent task logged in.
        return 1 if $@ =~ /already (?:present|exists)|\b(?:rc=|exit code\s+)15\b/i;
        croak "iSCSI login failed for '$target_iqn': $@";
    }

    return 1;
}

=head2 logout($target_iqn)

Logs out of C<$target_iqn>. Returns 1 on success, 0 if the session was not
active (treated as a warning, not an error).

=cut

sub logout {
    my ($self, $target_iqn) = @_;
    croak "logout: target_iqn is required" unless defined $target_iqn && length $target_iqn;

    $self->{logger}->(info => "ISCSIManager: logout $target_iqn via $self->{portal}");

    eval {
        $self->_run('iscsiadm', '-m', 'node',
            '--targetname', $target_iqn,
            '--portal',     $self->{portal},
            '--logout');
    };
    if ($@) {
        $self->{logger}->(warning =>
            "ISCSIManager: logout warning (may already be logged out): $@");
        return 0;
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Session inspection
# ---------------------------------------------------------------------------

=head2 is_logged_in($target_iqn)

Returns 1 if there is an active iSCSI session for C<$target_iqn>, 0 otherwise.

=cut

sub is_logged_in {
    my ($self, $target_iqn) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'is_logged_in');

    # Match exact target IQN (never substring — vm-100-disk-0 must not match
    # vm-100-disk-0_snap1 or vm-100-disk-01).
    my @s = $self->sessions($target_iqn);
    return @s ? 1 : 0;
}

# ---------------------------------------------------------------------------
# Device path resolution
# ---------------------------------------------------------------------------

=head2 device_path($target_iqn, $lun)

Returns the stable C</dev/disk/by-path/> symlink path for the given target IQN
and LUN number (default 0).

The path is predictable and survives reboots, unlike C</dev/sdX> assignments.

=cut

sub device_path {
    my ($self, $target_iqn, $lun) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'device_path');
    $lun //= 0;
    croak "device_path: invalid lun '$lun'" unless $lun =~ /^(\d+)$/;
    $lun = $1;

    # Split portal into host and port safely for IPv4, bracketed IPv6, and bare IPv6.
    # systemd udev-builtin-path_id builds ip-<addr>:<port>-iscsi-... using the
    # raw address without brackets for IPv6.
    my ($host, $port);
    if ($self->{portal} =~ /^\[([0-9a-fA-F:]+(?:%[^\]]+)?)\](?::(\d+))?$/) {
        ($host, $port) = ($1, $2 // 3260);
    } elsif (($self->{portal} =~ tr/:/:/) >= 2) {
        ($host, $port) = ($self->{portal}, 3260);
    } else {
        ($host, $port) = $self->{portal} =~ /^(.+?)(?::(\d+))?$/;
        $port //= 3260;
    }

    return "/dev/disk/by-path/ip-${host}:${port}-iscsi-${target_iqn}-lun-${lun}";
}

# ---------------------------------------------------------------------------
# Multipath (opt-in, storage option 'multipath')
# ---------------------------------------------------------------------------

# Zero-fork sysfs reader for active Linux iSCSI sessions (matches PVE's native
# /sys/class/iscsi_session pattern). Used on real hosts when _run_cmd is not mocked.
sub _sessions_from_sysfs {
    my ($target_iqn) = @_;
    opendir my $dh, '/sys/class/iscsi_session' or return undef;
    my @entries = sort readdir($dh);
    closedir $dh;

    my @s;
    for my $ent (@entries) {
        next unless $ent =~ /^session(\d+)$/;
        my $sid = $1;
        open my $tfh, '<', "/sys/class/iscsi_session/$ent/targetname" or next;
        chomp(my $tname = <$tfh> // '');
        close $tfh;
        next unless $tname eq $target_iqn;

        my $addr = '';
        my $port = '3260';
        for my $af ("persistent_address", "address") {
            if (open my $afh, '<', "/sys/class/iscsi_connection/connection${sid}:0/$af") {
                chomp(my $v = <$afh> // '');
                close $afh;
                if (length $v) { $addr = $v; last }
            }
        }
        for my $pf ("persistent_port", "port") {
            if (open my $pfh, '<', "/sys/class/iscsi_connection/connection${sid}:0/$pf") {
                chomp(my $p = <$pfh> // '');
                close $pfh;
                if ($p =~ /^\d+$/) { $port = $p; last }
            }
        }
        # If a matching session lacks a readable sysfs address, abort the sysfs
        # fast path so sessions() falls back to `iscsiadm -m session` instead
        # of silently hiding an active session.
        return undef unless length $addr;
        my $portal = ($addr =~ /:/) ? "[$addr]:$port" : "$addr:$port";
        push @s, { sid => $sid, portal => $portal };
    }
    return \@s;
}

=head2 sessions($target_iqn)

Returns the active sessions for C<$target_iqn> as a list of
C<{ sid =E<gt> ..., portal =E<gt> 'ip:port' }>, read directly from
C</sys/class/iscsi_session> (zero forks) or parsed from C<iscsiadm -m session>.
Empty list when there are none.

=cut

sub sessions {
    my ($self, $target_iqn) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'sessions');

    if (!$self->{_run_cmd} && -d '/sys/class/iscsi_session') {
        my $sys = _sessions_from_sysfs($target_iqn);
        return @$sys if defined $sys;
    }

    # Non-zero exit from 'iscsiadm -m session' means no sessions at all.
    my $out = eval { $self->_run('iscsiadm', '-m', 'session') } // '';
    my @s;
    for my $line (split /\r?\n/, $out) {
        # tcp: [3] 10.0.0.1:3260,1 iqn... (non-flash)   /  [fd00::1]:3260,1 for IPv6
        if ($line =~ /^\S+:\s+\[(\d+)\]\s+(\[[0-9a-fA-F:.]+(?:%[^\]]+)?\]:\d+|[0-9a-fA-F:.]+:\d+),\d+\s+(\S+)/) {
            push @s, { sid => $1, portal => $2 } if $3 eq $target_iqn;
        }
    }
    return @s;
}

=head2 discover_portals($target_iqn)

Sendtargets discovery against the configured portal; returns every
C<ip:port> QuantaStor advertises for C<$target_iqn> (one per path).
Retries briefly because a just-added ACL can take a moment to show up.
Caches the full discovery map briefly so bulk multi-disk activations run one
discovery instead of one per disk. Dies if none are found.

=cut

sub discover_portals {
    my ($self, $target_iqn, %opt) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'discover_portals');

    my $ckey = $self->_cache_tag();
    my $now  = $self->{_time}->();
    if (!$opt{no_cache} && (my $ent = $DISCOVERY_CACHE{$ckey})) {
        if ($now - $ent->{ts} < $DISCOVERY_TTL
            && ref($ent->{by_iqn}{$target_iqn}) eq 'ARRAY'
            && @{ $ent->{by_iqn}{$target_iqn} })
        {
            return @{ $ent->{by_iqn}{$target_iqn} };
        }
    }

    my $tries = $opt{tries} // 5;
    my $delay = $opt{delay} // 1;
    my $last_err;

    for my $attempt (1 .. $tries) {
        my $out = eval { $self->_run('iscsiadm', '-m', 'discovery',
            '-t', 'sendtargets', '-p', $self->{portal}) };
        $last_err = $@ if $@;
        $out //= '';

        my %by_iqn;
        for my $line (split /\r?\n/, $out) {
            $line =~ s/^\s+|\s+$//g;
            next unless $line =~ /^(\[[0-9a-fA-F:.]+(?:%[^\]]+)?\]:\d+|[0-9a-fA-F:.]+:\d+),\d+\s+(\S+)$/;
            $by_iqn{$2}{$1} = 1;
        }

        if (%by_iqn) {
            my %sorted = map { $_ => [ sort keys %{ $by_iqn{$_} } ] } keys %by_iqn;
            $DISCOVERY_CACHE{$ckey} = { ts => $self->{_time}->(), by_iqn => \%sorted };
        }

        my @portals = sort keys %{ $by_iqn{$target_iqn} // {} };
        if (@portals) {
            $self->{logger}->(info => "ISCSIManager: discovered "
                . scalar(@portals) . " portal(s) for $target_iqn");
            return @portals;
        }
        $self->{_sleep}->($delay) if $attempt < $tries;
    }

    croak "discover_portals: no portals found for '$target_iqn' via "
        . "$self->{portal} after $tries attempts"
        . (defined $last_err ? " ($last_err)" : '');
}

# Probe a list of portals concurrently using non-blocking sockets + IO::Select
# (paying max 1.0s total instead of 3s x N_unreachable sequentially), with a
# short process-local reachability cache across bulk multi-disk activations.
sub _check_portals_reachable {
    my ($self, @portals) = @_;
    return {} unless @portals;

    # Preserve custom single-portal stub contract used by existing unit tests.
    if ($self->{_portal_reachable} && !$self->{_portals_reachable_batch}) {
        return { map { $_ => ($self->{_portal_reachable}->($_) ? 1 : 0) } @portals };
    }

    my $ckey = $self->_cache_tag();
    my $now  = $self->{_time}->();
    my %res;
    my @to_probe;

    for my $p (@portals) {
        my $pk = "$ckey|$p";
        if (my $ent = $PORTAL_REACH_CACHE{$pk}) {
            my $ttl = $ent->{ok} ? $PORTAL_REACH_TTL : $PORTAL_REACH_NEG_TTL;
            if ($now - $ent->{ts} < $ttl) {
                $res{$p} = $ent->{ok};
                next;
            }
            delete $PORTAL_REACH_CACHE{$pk};
        }
        push @to_probe, $p;
    }

    if (@to_probe) {
        my $probed = $self->{_portals_reachable_batch}
            ? $self->{_portals_reachable_batch}->(\@to_probe)
            : _default_portals_reachable_batch(\@to_probe, 1.0);
        my $ts = $self->{_time}->();
        for my $p (@to_probe) {
            my $ok = $probed->{$p} ? 1 : 0;
            $res{$p} = $ok;
            $PORTAL_REACH_CACHE{"$ckey|$p"} = { ok => $ok, ts => $ts };
        }
    }

    return \%res;
}

sub _default_portals_reachable_batch {
    my ($portals_ref, $timeout) = @_;
    $timeout //= 1.0;

    my %result;
    my %sock_to_portal;
    my $sel = IO::Select->new();

    for my $portal (@$portals_ref) {
        my ($host, $port) = $portal =~ /^\[?([^\]]+?)\]?:(\d+)$/;
        unless (defined $host && defined $port) {
            $result{$portal} = 0;
            next;
        }
        my $s = IO::Socket::IP->new(
            PeerHost => $host,
            PeerPort => $port,
            Blocking => 0,
        );
        if (!$s) {
            $result{$portal} = 0;
            next;
        }
        $sock_to_portal{$s} = $portal;
        $sel->add($s);
    }

    my $deadline = time() + $timeout;
    while ($sel->count() > 0) {
        my $rem = $deadline - time();
        last if $rem <= 0;
        my @ready = $sel->can_write($rem);
        last unless @ready;
        for my $s (@ready) {
            my $portal = delete $sock_to_portal{$s};
            $sel->remove($s);
            my $err = unpack('i', getsockopt($s, SOL_SOCKET, SO_ERROR) // pack('i', 1));
            $result{$portal} = ($err == 0) ? 1 : 0;
            close $s;
        }
    }

    for my $s ($sel->handles()) {
        my $portal = delete $sock_to_portal{$s};
        $result{$portal} = 0 if defined $portal;
        close $s;
    }

    return \%result;
}

=head2 login_all($target_iqn)

Logs in to every advertised portal for C<$target_iqn> that does not already
have a session, so repeated activation is a no-op. Unreachable portals are
probed in parallel and cached briefly so bulk multi-disk activations do not
block repeatedly. Dies only if no path ends up logged in. Falls back to a
single-portal C<login()> when discovery fails.

=cut

sub login_all {
    my ($self, $target_iqn) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'login_all');

    my @portals = eval { $self->discover_portals($target_iqn) };
    if (!@portals) {
        $self->{logger}->(warning => "ISCSIManager: multipath discovery failed for "
            . "$target_iqn, falling back to single-portal login: $@");
        return $self->login($target_iqn);
    }

    my %have = map { $_->{portal} => 1 } $self->sessions($target_iqn);
    my @missing = grep { !$have{$_} } @portals;
    my $ok = scalar(grep { $have{$_} } @portals);
    return $ok unless @missing;

    my $reach = $self->_check_portals_reachable(@missing);
    my @errs;
    my $ckey = $self->_cache_tag();

    for my $portal (@missing) {
        unless ($reach->{$portal}) {
            push @errs, "$portal: not reachable on TCP, skipped";
            next;
        }
        eval {
            $self->_run('iscsiadm', '-m', 'node',
                '--targetname', $target_iqn,
                '--portal', $portal, '--login');
            $ok++;
        };
        if (my $err = $@) {
            if ($err =~ /already (?:present|exists)|\b(?:rc=|exit code\s+)15\b/i) {
                $ok++;
            } else {
                # Invalidate cached positive reachability on login failure.
                delete $PORTAL_REACH_CACHE{"$ckey|$portal"};
                push @errs, "$portal: $err";
            }
        }
    }
    unless ($ok) {
        # Clear cached discovery and reachability (including negative entries) on
        # total failure so immediate retries re-discover and re-probe live portals.
        delete $DISCOVERY_CACHE{$ckey};
        delete $PORTAL_REACH_CACHE{"$ckey|$_"} for @missing;
        croak "login_all: all logins failed for '$target_iqn': " . join('; ', @errs);
    }

    $self->{logger}->(warning => "ISCSIManager: some paths failed for $target_iqn: "
        . join('; ', @errs)) if @errs;
    $self->{logger}->(info => "ISCSIManager: $ok/" . scalar(@portals)
        . " path(s) up for $target_iqn");
    return $ok;
}

# True if the portal accepts a TCP connection within 3 seconds.
sub _default_portal_reachable {
    my ($portal) = @_;
    my ($host, $port) = $portal =~ /^\[?([^\]]+?)\]?:(\d+)$/ or return 0;
    my $s = IO::Socket::IP->new(PeerHost => $host, PeerPort => $port, Timeout => 3)
        or return 0;
    close $s;
    return 1;
}

=head2 logout_all($target_iqn)

Logs out every active session for C<$target_iqn> (from C<sessions()>, so it
works after the ACL is gone or with discovery unreachable). Non-fatal; call
C<flush_map()> first.

=cut

sub logout_all {
    my ($self, $target_iqn) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'logout_all');

    my @s = $self->sessions($target_iqn);
    return 1 unless @s;

    for my $sess (@s) {
        my $portal = $sess->{portal};
        eval {
            $self->_run('iscsiadm', '-m', 'node',
                '--targetname', $target_iqn,
                '--portal', $portal, '--logout');
        };
        if (my $err = $@) {
            # Fallback to session-ID logout if /etc/iscsi/nodes record was pruned.
            eval { $self->_run('iscsiadm', '-m', 'session', '-r', $sess->{sid}, '--logout') };
            $self->{logger}->(warning => "ISCSIManager: logout of $target_iqn via "
                . "$portal failed: $err") if $@;
        }
    }
    return 1;
}

=head2 rescan_all($target_iqn)

Rescans every session for C<$target_iqn> so each path sees a resized LUN.
Returns the number of sessions rescanned (0 when none are active).

=cut

sub rescan_all {
    my ($self, $target_iqn) = @_;
    my $n = 0;
    for my $s ($self->sessions($target_iqn)) {
        eval { $self->_run('iscsiadm', '-m', 'session', '-r', $s->{sid}, '--rescan') };
        if ($@) {
            $self->{logger}->(warning => "ISCSIManager: rescan of session $s->{sid} "
                . "($target_iqn) failed: $@");
            next;
        }
        $n++;
    }
    return $n;
}

=head2 map_path($wwid)

Returns the stable link to the multipath device for C<$wwid>. The dm-uuid
link does not depend on C<user_friendly_names> or aliases.

=cut

sub map_path {
    my ($self, $wwid) = @_;
    $wwid = _validate_wwid($wwid, 'map_path');
    return "/dev/disk/by-id/dm-uuid-mpath-$wwid";
}

sub _wwid_already_listed {
    my ($self, $wwid) = @_;
    open my $fh, '<', $self->{_wwids_file} or return 0;
    while (my $line = <$fh>) {
        if ($line =~ m{^\s*/\Q$wwid\E/\s*$}) {
            close $fh;
            return 1;
        }
    }
    close $fh;
    return 0;
}

sub add_map {
    my ($self, $wwid, $max_wait) = @_;
    $wwid = _validate_wwid($wwid, 'add_map');
    $max_wait //= 30;

    my $path = $self->map_path($wwid);
    eval { $self->_run('multipath', '-a', $wwid) } unless $self->_wwid_already_listed($wwid);

    my @backoff = (0.05, 0.1, 0.2, 0.4, 0.8, 1.0);
    my $idx = 0;
    my $elapsed = 0;
    my $next_mp = 0;

    while ($elapsed < $max_wait) {
        if ($elapsed >= $next_mp) {
            eval { $self->_run('multipath', $wwid) };
            $next_mp = $elapsed + 5;
        }
        return 1 if $self->{_path_exists}->($path);
        my $step = $backoff[$idx];
        $idx++ if $idx < $#backoff;
        my $rem = $max_wait - $elapsed;
        $step = $rem if $step > $rem;
        $self->{_sleep}->($step);
        $elapsed += $step;
    }
    return 1 if $self->{_path_exists}->($path);
    $self->{logger}->(warning => "ISCSIManager: timeout waiting for multipath map '$path'");
    return 0;
}

sub flush_map {
    my ($self, $wwid) = @_;
    $wwid = _validate_wwid($wwid, 'flush_map');
    return 1 unless $self->{_path_exists}->($self->map_path($wwid));
    eval { $self->_run('multipath', '-f', $wwid) };
    croak "flush_map: could not flush multipath map $wwid (still in use?): $@" if $@;
    return 1;
}

sub resize_map {
    my ($self, $wwid) = @_;
    $wwid = _validate_wwid($wwid, 'resize_map');
    my $out = eval { $self->_run('multipathd', 'resize', 'map', $wwid) };
    if ($@) {
        $self->{logger}->(warning => "ISCSIManager: multipathd resize of $wwid failed: $@");
        return 0;
    }
    # multipathd commonly prints "fail" to stdout while exiting with rc=0.
    if (defined $out && $out =~ /^\s*(?:fail|timeout)\b/mi) {
        $self->{logger}->(warning => "ISCSIManager: multipathd resize of $wwid returned: $out");
        return 0;
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Wait for session teardown
# ---------------------------------------------------------------------------

sub wait_for_logout {
    my ($self, $target_iqn, $max_wait) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'wait_for_logout');

    $max_wait //= 60;
    my @backoff = (0.05, 0.1, 0.2, 0.4, 0.8, 1.0, 2.0);
    my $idx     = 0;
    my $elapsed = 0;

    $self->{logger}->(
        info => "ISCSIManager: waiting for logout of '$target_iqn' (max ${max_wait}s)");

    while ($elapsed < $max_wait) {
        return 1 unless $self->is_logged_in($target_iqn);
        my $step = $backoff[$idx];
        $idx++ if $idx < $#backoff;
        my $rem = $max_wait - $elapsed;
        $step = $rem if $step > $rem;
        $self->{_sleep}->($step);
        $elapsed += $step;
    }
    return 1 unless $self->is_logged_in($target_iqn);

    $self->{logger}->(
        warning => "ISCSIManager: timeout waiting for logout of '$target_iqn'");
    return 0;
}

# ---------------------------------------------------------------------------
# Wait for block device to appear after login
# ---------------------------------------------------------------------------

sub wait_for_device {
    my ($self, $target_iqn, $lun, $max_wait) = @_;
    $target_iqn = _validate_iqn($target_iqn, 'wait_for_device');
    $lun      //= 0;
    $max_wait //= 30;

    my $path    = $self->device_path($target_iqn, $lun);
    my @backoff = (0.05, 0.1, 0.2, 0.4, 0.8, 1.0);
    my $idx     = 0;
    my $elapsed = 0;

    while ($elapsed < $max_wait) {
        return 1 if $self->{_path_exists}->($path);
        my $step = $backoff[$idx];
        $idx++ if $idx < $#backoff;
        my $rem = $max_wait - $elapsed;
        $step = $rem if $step > $rem;
        $self->{_sleep}->($step);
        $elapsed += $step;
    }
    return 1 if $self->{_path_exists}->($path);

    $self->{logger}->(
        warning => "ISCSIManager: timeout waiting for device '$path'");
    return 0;
}

# ---------------------------------------------------------------------------
# Session rescan
# ---------------------------------------------------------------------------

=head2 rescan($target_iqn)

Rescans the iSCSI session for C<$target_iqn> to refresh LUN geometry in the
kernel.  Must be called after the storage side has resized a LUN while the
session is active (e.g. after a C<volume_resize> on a running VM), so that
the kernel block device reports the updated capacity before callers query it.

Returns 1 on success, 0 if the session is not active (no-op, not an error).

=cut

sub rescan {
    my ($self, $target_iqn) = @_;
    croak "rescan: target_iqn is required"
        unless defined $target_iqn && length $target_iqn;

    return 0 unless $self->is_logged_in($target_iqn);

    $self->{logger}->(info => "ISCSIManager: rescan session for $target_iqn");

    eval {
        $self->_run('iscsiadm', '-m', 'node',
            '--targetname', $target_iqn,
            '--portal',     $self->{portal},
            '--rescan');
    };
    if ($@) {
        $self->{logger}->(warning =>
            "ISCSIManager: rescan warning for '$target_iqn': $@");
        return 0;
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Transport contract
# ---------------------------------------------------------------------------

=head1 TRANSPORT CONTRACT

The plugin drives every transport through the same volume-keyed methods so it
never inspects C<$vol-E<gt>{iqn}> itself. L<PVE::Storage::QuantaStor::FCManager>
implements the same set. The iSCSI versions are thin wrappers over the
IQN-keyed methods above; QuantaStor presents each volume as its own target at
LUN 0, so the IQN alone identifies the device.

=head2 transport_name / initiator_ids / initiator_id / is_exported / attach /
detach / is_attached / wait_for_attached / wait_for_detached /
volume_device_path / rescan_volume / missing_device_hint

=cut

sub transport_name { return 'iscsi' }

sub initiator_ids { my ($self) = @_; return ($self->get_initiator_iqn()) }
sub initiator_id  { my ($self) = @_; return $self->get_initiator_iqn() }

sub is_exported {
    my ($self, $vol) = @_;
    return (defined $vol->{iqn} && length $vol->{iqn}) ? 1 : 0;
}

sub attach            { my ($self, $vol) = @_;     return $self->login($vol->{iqn}) }
sub detach            { my ($self, $vol) = @_;     return $self->logout($vol->{iqn}) }
sub is_attached       { my ($self, $vol) = @_;     return $self->is_logged_in($vol->{iqn}) }
sub wait_for_attached { my ($self, $vol, $m) = @_; return $self->wait_for_device($vol->{iqn}, 0, $m) }
sub wait_for_detached { my ($self, $vol, $m) = @_; return $self->wait_for_logout($vol->{iqn}, $m) }
sub volume_device_path { my ($self, $vol) = @_;    return $self->device_path($vol->{iqn}, 0) }
sub rescan_volume     { my ($self, $vol) = @_;     return $self->rescan($vol->{iqn}) }

sub missing_device_hint {
    return "check that iscsid is running and the LUN is exported";
}

1;
