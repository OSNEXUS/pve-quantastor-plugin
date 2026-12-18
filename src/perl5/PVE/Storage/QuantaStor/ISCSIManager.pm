package PVE::Storage::QuantaStor::ISCSIManager;

use strict;
use warnings;
use Carp qw(croak);
use IO::Select;
use IO::Socket::IP;
use Socket qw(AI_NUMERICHOST SOL_SOCKET SO_ERROR);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use PVE::Storage::QuantaStor::TaskAbort qw($TASK_ABORT);

our $VERSION = '1.0.0';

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

    croak "ISCSIManager: 'portal' is required" unless $args{portal};

    my $self = {
        portal          => $args{portal},
        logger          => $args{logger}         // sub {},
        _run_cmd        => $args{_run_cmd},
        _sysfs_root     => $args{_sysfs_root} // '/sys',
        _discovery      => $args{_discovery} // {},
        _initiator_file => $args{_initiator_file} // '/etc/iscsi/initiatorname.iscsi',

        # Coderef receiving a single path string, returning truthy if the path
        # currently exists. Default uses -e on the filesystem; tests inject a
        # stub so they don't touch /dev/disk/by-path.
        _path_exists    => $args{_path_exists}   // sub { -e $_[0] },

        # Coderef receiving a number of seconds to sleep. Default is the
        # built-in sleep; tests inject a no-op so wait_for_* loops are instant.
        _sleep          => $args{_sleep}         // sub { sleep $_[0] },

        # Coderef receiving an 'ip:port' (or '[ipv6]:port') portal, returning
        # truthy if it accepts a TCP connection. Tests inject a stub.
        _portal_reachable => $args{_portal_reachable},
    };

    return bless $self, $class;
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
    die $@ if $@ =~ $TASK_ABORT;

    # Fallback: IPC::Open3 with multiplexed IO::Select read so large stderr
    # output cannot deadlock against a blocked stdout read.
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
    die $@ if $@ =~ $TASK_ABORT;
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
    croak "login: target_iqn is required" unless defined $target_iqn && length $target_iqn;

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
    die $@ if $@ =~ $TASK_ABORT;
    if (my $err = $@) {
        # iscsiadm exit code 15 (ISCSI_ERR_SESS_EXISTS) means the session is
        # already logged in (e.g. concurrent activation race) — idempotent.
        return 1 if $err =~ /\b(?:rc=|exit code\s+)15\b|already (?:exists|present)/i;
        croak "iSCSI login failed for '$target_iqn': $err";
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
    die $@ if $@ =~ $TASK_ABORT;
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
    croak "is_logged_in: target_iqn is required" unless defined $target_iqn && length $target_iqn;

    # Exact target IQN match: substring match would confuse 'vm-100-disk-0'
    # with its snapshot 'vm-100-disk-0_snap1'.
    return scalar($self->sessions($target_iqn)) ? 1 : 0;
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
    croak "device_path: target_iqn is required" unless defined $target_iqn && length $target_iqn;
    $lun //= 0;

    # Split portal into host and port (supporting bare IPv6, bracketed IPv6,
    # IPv4, and hostnames). systemd udev-builtin-path_id leaves IPv6 unbracketed.
    my ($host, $port);
    if ($self->{portal} =~ /^\[([0-9a-fA-F:.]+)\](?::(\d+))?$/) {
        ($host, $port) = ($1, $2);
    } elsif (($self->{portal} =~ tr/:/:/) >= 2) {
        ($host, $port) = ($self->{portal}, undef);
    } else {
        ($host, $port) = $self->{portal} =~ /^(.+?)(?::(\d+))?$/;
    }
    $port //= 3260;

    return "/dev/disk/by-path/ip-${host}:${port}-iscsi-${target_iqn}-lun-${lun}";
}

# ---------------------------------------------------------------------------
# Multipath (opt-in, storage option 'multipath')
# ---------------------------------------------------------------------------

sub _sysfs_value {
    my ($path) = @_;
    open my $fh, '<', $path or return undef;
    my $value = <$fh>;
    return undef unless defined $value;
    chomp $value;
    return $value;
}

# An unreadable entry can be a session in transition. Fall back to iscsiadm
# for the whole list rather than reporting a partially observed teardown.
sub _sessions_from_sysfs {
    my ($self, $target_iqn) = @_;
    my $class = "$self->{_sysfs_root}/class";
    opendir my $dh, "$class/iscsi_session" or return undef;
    my @sessions;
    for my $entry (sort readdir $dh) {
        next unless $entry =~ /^session(\d+)$/;
        my $sid = $1;
        my $target = _sysfs_value("$class/iscsi_session/session$sid/targetname");
        return undef unless defined $target && length $target && $target ne '(null)';
        next unless $target eq $target_iqn;

        my $dir = "$class/iscsi_connection/connection${sid}:0";
        my $portal;
        for my $prefix ('persistent_', '') {
            my $addr = _sysfs_value("$dir/${prefix}address");
            my $port = _sysfs_value("$dir/${prefix}port");
            next unless defined $addr && $addr =~ /^([0-9a-fA-F:.]+)$/;
            my $host = $1;
            next unless defined $port && $port =~ /^(\d+)$/ && $1 > 0 && $1 <= 65535;
            $port = $1;
            $portal = $host =~ /:/ ? "[$host]:$port" : "$host:$port";
            last;
        }
        return undef unless $portal;
        push @sessions, { sid => $sid, portal => $portal };
    }
    return \@sessions;
}

=head2 sessions($target_iqn)

Returns the active sessions for C<$target_iqn> as a list of
C<{ sid =E<gt> ..., portal =E<gt> 'ip:port' }>. Reads Linux sysfs first,
falling back to C<iscsiadm -m session> when unavailable or incomplete.

=cut

sub sessions {
    my ($self, $target_iqn) = @_;
    croak "sessions: target_iqn is required"
        unless defined $target_iqn && length $target_iqn;

    my $sessions = $self->_sessions_from_sysfs($target_iqn);
    return @$sessions if defined $sessions;

    # Non-zero exit from 'iscsiadm -m session' means no sessions at all.
    my $out = eval { $self->_run('iscsiadm', '-m', 'session') } // '';
    die $@ if $@ =~ $TASK_ABORT;
    my @s;
    for my $line (split /\r?\n/, $out) {
        # tcp: [3] 10.0.0.1:3260,1 iqn... (non-flash)   /  [fd00::1]:3260,1 for IPv6
        next unless $line =~ /^\S+:\s+\[(\d+)\]\s+(\[[0-9a-fA-F:.]+\]:\d+|[\d.]+:\d+),\d+\s+(\S+)/;
        push @s, { sid => $1, portal => $2 } if $3 eq $target_iqn;
    }
    return @s;
}

=head2 discover_portals($target_iqn)

Sendtargets discovery against the configured portal; returns every
C<ip:port> QuantaStor advertises for C<$target_iqn> (one per path).
Retries briefly because a just-added ACL can take a moment to show up.
Dies if none are found.

=cut

sub discover_portals {
    my ($self, $target_iqn, %opt) = @_;
    croak "discover_portals: target_iqn is required"
        unless defined $target_iqn && length $target_iqn;

    # A SendTargets response covers other disks on the same portal. Consume
    # each advertised target once, never cache misses or TCP reachability.
    my $cache = $self->{_discovery};
    if (($cache->{pid} // 0) == $$ && $cache->{portal} eq $self->{portal}
        && clock_gettime(CLOCK_MONOTONIC) - $cache->{ts} < 5) {
        if (my $hit = delete $cache->{targets}{$target_iqn}) {
            ${ $opt{cached} } = 1 if $opt{cached};
            return sort keys %$hit;
        }
    }
    %$cache = ();

    my $tries = $opt{tries} // 5;
    my $delay = $opt{delay} // 1;

    for my $attempt (1 .. $tries) {
        my $out = eval { $self->_run('iscsiadm', '-m', 'discovery',
            '-t', 'sendtargets', '-p', $self->{portal}) } // '';
        die $@ if $@ =~ $TASK_ABORT;

        my %targets;
        for my $line (split /\r?\n/, $out) {
            $line =~ s/^\s+|\s+$//g;
            next unless $line =~ /^(\[[0-9a-fA-F:.]+\]:\d+|[\d.]+:\d+),\d+\s+(\S+)$/;
            $targets{$2}{$1} = 1;
        }

        my @portals = sort keys %{ delete $targets{$target_iqn} // {} };
        if (@portals) {
            %$cache = (pid => $$, portal => $self->{portal},
                ts => clock_gettime(CLOCK_MONOTONIC), targets => \%targets);
            $self->{logger}->(info => "ISCSIManager: discovered "
                . scalar(@portals) . " portal(s) for $target_iqn");
            return @portals;
        }
        $self->{_sleep}->($delay) if $attempt < $tries;
    }

    croak "discover_portals: no portals found for '$target_iqn' via "
        . "$self->{portal} after $tries attempts";
}

# Start every missing path before waiting. Writability alone also signals
# failure. An immediate connect error can even leave SO_ERROR at zero.
sub _probe_portals {
    my ($self, @portals) = @_;
    return {} unless @portals;
    if (my $probe = $self->{_portal_reachable}) {
        return { map { $_ => $probe->($_) } @portals };
    }

    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 3;
    my $pending = IO::Select->new();
    my (%portal_for, %reachable);
    for my $portal (@portals) {
        my ($host, $port) = $portal =~ /^\[?([^\]]+?)\]?:(\d+)$/ or next;
        local $! = 0;
        my $sock = IO::Socket::IP->new(
            PeerHost => $host, PeerPort => $port, Blocking => 0,
            GetAddrInfoFlags => AI_NUMERICHOST, Proto => 'tcp',
        ) or next;
        unless ($!{EINPROGRESS}) {
            $reachable{$portal} = 1 if !$! && getpeername($sock);
            next;
        }
        $portal_for{fileno $sock} = $portal;
        $pending->add($sock);
    }
    while ($pending->count) {
        my $left = $deadline - clock_gettime(CLOCK_MONOTONIC);
        last if $left <= 0;
        local $! = 0;
        my @ready = $pending->can_write($left);
        next if !@ready && $!{EINTR};
        last unless @ready;
        for my $sock (@ready) {
            $pending->remove($sock);
            my $error = $sock->getsockopt(SOL_SOCKET, SO_ERROR);
            $reachable{$portal_for{fileno $sock}} = 1
                if defined $error && !$error && getpeername($sock);
            close $sock;
        }
    }
    close $_ for $pending->handles;
    return \%reachable;
}

=head2 login_all($target_iqn)

Logs in to every advertised portal for C<$target_iqn> that does not already
have a session, so repeated activation is a no-op. Probe missing paths in
parallel and skip portals that do not accept TCP within 3 seconds. Dies only if no
path ends up logged in. Falls back to a single-portal C<login()> when
discovery fails.

=cut

sub login_all {
    my ($self, $target_iqn) = @_;

    my ($cached, $login_error);
    my @portals = eval { $self->discover_portals($target_iqn, cached => \$cached) };
    die $@ if $@ =~ $TASK_ABORT;
    if (!@portals) {
        $self->{logger}->(warning => "ISCSIManager: multipath discovery failed for "
            . "$target_iqn, falling back to single-portal login: $@");
        return $self->login($target_iqn);
    }

    my %have = map { $_->{portal} => 1 } $self->sessions($target_iqn);
    my ($ok, @errs) = (scalar(grep { $have{$_} } @portals));
    my @missing = grep { !$have{$_} } @portals;
    my $reachable = eval { $self->_probe_portals(@missing) };
    my $probe_error = $@;
    die $probe_error if $probe_error =~ $TASK_ABORT;
    for my $portal (@missing) {
        last if $probe_error;
        # An advertised portal this node cannot reach would otherwise cost
        # iscsiadm's full login retry budget (~2 min) on every activation.
        unless ($reachable->{$portal}) {
            push @errs, "$portal: not reachable on TCP, skipped";
            next;
        }
        eval {
            $self->_run('iscsiadm', '-m', 'node',
                '--targetname', $target_iqn,
                '--portal', $portal, '--login');
            $ok++;
        };
        die $@ if $@ =~ $TASK_ABORT;
        if (my $err = $@) {
            if ($err =~ /\b(?:rc=|exit code\s+)15\b|already (?:exists|present)/i) {
                $ok++;
            } else {
                $login_error = 1;
                push @errs, "$portal: $err";
            }
        }
    }
    # Keep the batch when only unroutable paths were skipped. On a cached
    # failure, clearing it forces one fresh SendTargets and session check.
    if ($probe_error || $login_error || !$ok) {
        %{ $self->{_discovery} } = ();
        return $self->login_all($target_iqn) if $cached;
        die $probe_error if $probe_error;
    }
    croak "login_all: all logins failed for '$target_iqn': " . join('; ', @errs)
        unless $ok;

    $self->{logger}->(warning => "ISCSIManager: some paths failed for $target_iqn: "
        . join('; ', @errs)) if @errs;
    $self->{logger}->(info => "ISCSIManager: $ok/" . scalar(@portals)
        . " path(s) up for $target_iqn");
    return $ok;
}

# True if the configured portal accepts a TCP connection (3s probe). iscsiadm
# reports "no node record" (exit 21) both when the target hides itself from
# this node and when discovery could not reach the portal at all.
sub portal_reachable {
    my ($self) = @_;
    my $p = $self->{portal};
    my $probe = $self->{_portal_reachable} // \&_default_portal_reachable;
    # A bare IPv6 address has several colons and no brackets: it is all host.
    return $probe->("[$p]:3260") if $p !~ /\[/ && ($p =~ tr/://) > 1;
    my ($host, $port) = $p =~ /^(.+?)(?::(\d+))?$/;
    return $probe->($host . ':' . ($port // 3260));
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

    my @s = $self->sessions($target_iqn);
    return $self->logout($target_iqn) unless @s;

    for my $portal (map { $_->{portal} } @s) {
        eval {
            $self->_run('iscsiadm', '-m', 'node',
                '--targetname', $target_iqn,
                '--portal', $portal, '--logout');
        };
        die $@ if $@ =~ $TASK_ABORT;
        $self->{logger}->(warning => "ISCSIManager: logout of $target_iqn via "
            . "$portal failed: $@") if $@;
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
        die $@ if $@ =~ $TASK_ABORT;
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
    return "/dev/disk/by-id/dm-uuid-mpath-$wwid";
}

=head2 add_map($wwid, $max_wait)

Whitelists C<$wwid> and builds its multipath map (this WWID only, unlike
C<multipath -r>), then waits for C<map_path()> to appear. Returns 1 when it
exists, 0 on timeout.

=cut

sub add_map {
    my ($self, $wwid, $max_wait) = @_;
    croak "add_map: wwid is required" unless defined $wwid && length $wwid;
    $max_wait //= 30;

    eval { $self->_run('multipath', '-a', $wwid) };   # "already in wwids" is fine
    die $@ if $@ =~ $TASK_ABORT;
    my $path = $self->map_path($wwid);
    for (my $t = 0; $t < $max_wait; $t++) {
        # Re-issue every few seconds: paths may still be appearing.
        if ($t % 5 == 0) {
            eval { $self->_run('multipath', $wwid) };
            die $@ if $@ =~ $TASK_ABORT;
        }
        return 1 if $self->{_path_exists}->($path);
        $self->{_sleep}->(1);
    }
    return 1 if $self->{_path_exists}->($path);
    $self->{logger}->(warning => "ISCSIManager: timeout waiting for multipath map '$path'");
    return 0;
}

=head2 flush_map($wwid)

Removes the multipath map for C<$wwid> if one exists. Must run before the
paths are logged out: a map left without paths queues I/O and can hang
anything that touches it. Dies if the map is still in use.

=cut

sub flush_map {
    my ($self, $wwid) = @_;
    return 1 unless $self->{_path_exists}->($self->map_path($wwid));
    eval { $self->_run('multipath', '-f', $wwid) };
    die $@ if $@ =~ $TASK_ABORT;
    croak "flush_map: could not flush multipath map $wwid (still in use?): $@" if $@;
    return 1;
}

=head2 resize_map($wwid)

Tells multipathd to pick up a resized LUN. Call after C<rescan_all()>.
Returns 1 on success, 0 on failure (logged).

=cut

sub resize_map {
    my ($self, $wwid) = @_;
    my $out = eval { $self->_run('multipathd', 'resize', 'map', $wwid) };
    die $@ if $@ =~ $TASK_ABORT;
    if ($@) {
        $self->{logger}->(warning => "ISCSIManager: multipathd resize of $wwid failed: $@");
        return 0;
    }
    # multipathd often exits 0 while printing "fail" or "timeout" on stdout.
    if (defined $out && $out =~ /^\s*(?:fail|timeout)\b/mi) {
        $self->{logger}->(warning => "ISCSIManager: multipathd resize of $wwid returned: $out");
        return 0;
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Wait for session teardown
# ---------------------------------------------------------------------------

=head2 wait_for_logout($target_iqn, $max_wait)

Polls C<is_logged_in> until the session disappears or C<$max_wait> seconds
(default 60) have elapsed. Returns 1 if the session is gone, 0 on timeout.

Caller must invoke C<logout()> first — this method only waits; it does not
initiate the logout itself.

Used before volume rollback or deletion to ensure the OS has released the
block device before QuantaStor attempts to modify the volume.

=cut

sub wait_for_logout {
    my ($self, $target_iqn, $max_wait) = @_;
    croak "wait_for_logout: target_iqn is required"
        unless defined $target_iqn && length $target_iqn;

    $max_wait //= 60;
    my $interval = 2;
    my $elapsed  = 0;

    $self->{logger}->(
        info => "ISCSIManager: waiting for logout of '$target_iqn' (max ${max_wait}s)");

    while ($elapsed < $max_wait) {
        return 1 unless $self->is_logged_in($target_iqn);
        $self->{_sleep}->($interval);
        $elapsed += $interval;
    }

    $self->{logger}->(
        warning => "ISCSIManager: timeout waiting for logout of '$target_iqn'");
    return 0;
}

# ---------------------------------------------------------------------------
# Wait for block device to appear after login
# ---------------------------------------------------------------------------

=head2 wait_for_device($target_iqn, $lun, $max_wait)

Polls C</dev/disk/by-path/> for the iSCSI device symlink to appear after a
login. udev creates this symlink asynchronously once the kernel SCSI layer
enumerates the new LUN, so we must wait before returning a path that QEMU
will try to open.

Returns 1 once the symlink exists, 0 on timeout. Default C<$max_wait> is 30
seconds; polling interval is 1 second.

=cut

sub wait_for_device {
    my ($self, $target_iqn, $lun, $max_wait) = @_;
    croak "wait_for_device: target_iqn is required"
        unless defined $target_iqn && length $target_iqn;
    $lun      //= 0;
    $max_wait //= 30;

    my $path     = $self->device_path($target_iqn, $lun);
    my $interval = 1;
    my $elapsed  = 0;

    while ($elapsed < $max_wait) {
        return 1 if $self->{_path_exists}->($path);
        $self->{_sleep}->($interval);
        $elapsed += $interval;
    }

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
    die $@ if $@ =~ $TASK_ABORT;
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
