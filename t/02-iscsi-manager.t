#!/usr/bin/perl
use strict;
use warnings;

use FindBin qw($Bin);
use lib "$Bin/../src/perl5";
use lib "$Bin/lib";

use Test::More;
use File::Temp qw(tempfile tempdir);
use File::Path qw(make_path);
use Test::QuantaStor::MockCmdRunner;
use PVE::Storage::QuantaStor::ISCSIManager;

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Returns (ISCSIManager, MockCmdRunner) wired together.
# Pass %runner_responses to configure command outcomes.
sub make_manager {
    my (%runner_responses) = @_;

    my $runner = Test::QuantaStor::MockCmdRunner->new(
        responses => \%runner_responses,
    );

    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal   => '10.0.0.1',
        _sysfs_root => "$Bin/no-sysfs",
        _run_cmd => $runner->as_coderef,
    );

    return ($mgr, $runner);
}

# Write a temporary initiatorname.iscsi file and return its path.
sub temp_initiator_file {
    my ($iqn) = @_;
    my ($fh, $path) = tempfile(UNLINK => 1);
    print $fh "## iSCSI Initiator Name\n";
    print $fh "InitiatorName=$iqn\n";
    close $fh;
    return $path;
}

# ---------------------------------------------------------------------------
# 1. Constructor validation
# ---------------------------------------------------------------------------

subtest 'constructor requires portal' => sub {
    eval { PVE::Storage::QuantaStor::ISCSIManager->new() };
    like $@, qr/portal.*required/i, 'dies without portal';
};

subtest 'constructor stores portal' => sub {
    my ($mgr) = make_manager();
    is $mgr->{portal}, '10.0.0.1', 'portal stored';
};

subtest 'constructor uses default initiator file path' => sub {
    my ($mgr) = make_manager();
    is $mgr->{_initiator_file}, '/etc/iscsi/initiatorname.iscsi', 'default path';
};

subtest 'constructor accepts custom initiator file path' => sub {
    my $path = temp_initiator_file('iqn.test');
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal          => '10.0.0.1',
        _initiator_file => $path,
    );
    is $mgr->{_initiator_file}, $path, 'custom path stored';
};

# ---------------------------------------------------------------------------
# 2. get_initiator_iqn
# ---------------------------------------------------------------------------

subtest 'get_initiator_iqn reads IQN from file' => sub {
    my $expected = 'iqn.1993-08.org.debian:01:aabbccddeeff';
    my $path = temp_initiator_file($expected);

    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal          => '10.0.0.1',
        _initiator_file => $path,
    );

    is $mgr->get_initiator_iqn(), $expected, 'IQN read correctly';
};

subtest 'get_initiator_iqn ignores comment lines' => sub {
    my ($fh, $path) = tempfile(UNLINK => 1);
    print $fh "# This is a comment\n";
    print $fh "## Another comment\n";
    print $fh "InitiatorName=iqn.2009-10.com.osnexus:node1\n";
    close $fh;

    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal          => '10.0.0.1',
        _initiator_file => $path,
    );

    is $mgr->get_initiator_iqn(), 'iqn.2009-10.com.osnexus:node1', 'IQN found after comments';
};

subtest 'get_initiator_iqn dies when file missing' => sub {
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal          => '10.0.0.1',
        _initiator_file => '/nonexistent/path/initiatorname.iscsi',
    );
    eval { $mgr->get_initiator_iqn() };
    like $@, qr/Cannot open/, 'dies on missing file';
};

subtest 'get_initiator_iqn dies when no InitiatorName entry' => sub {
    my ($fh, $path) = tempfile(UNLINK => 1);
    print $fh "# Just comments, no InitiatorName\n";
    close $fh;

    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal          => '10.0.0.1',
        _initiator_file => $path,
    );
    eval { $mgr->get_initiator_iqn() };
    like $@, qr/No InitiatorName found/, 'dies on empty file';
};

# ---------------------------------------------------------------------------
# 3. discover
# ---------------------------------------------------------------------------

subtest 'discover invokes iscsiadm discovery' => sub {
    my ($mgr, $runner) = make_manager(
        'discovery' => "10.0.0.1:3260,1 iqn.2009-10.com.osnexus:p:vol\n",
    );

    my $rc = $mgr->discover();
    is $rc, 1, 'returns 1 on success';
    ok $runner->was_called('discovery'), 'discovery command issued';
};

subtest 'discover returns 0 on failure (non-fatal)' => sub {
    my ($mgr, $runner) = make_manager(
        'discovery' => { _error => 'iscsiadm: No route to host' },
    );

    my $rc = $mgr->discover();
    is $rc, 0, 'returns 0 on failure without dying';
};

# ---------------------------------------------------------------------------
# 4. login
# ---------------------------------------------------------------------------

subtest 'login calls discovery then login' => sub {
    my ($mgr, $runner) = make_manager(
        'discovery'    => "10.0.0.1:3260,1 iqn.test\n",
        'node --login' => '',
    );

    my $rc = $mgr->login('iqn.2009-10.com.osnexus:pool:vm-100-disk-0');
    is $rc, 1, 'returns 1 on success';
    ok $runner->was_called('discovery'),    'discovery called';
    ok $runner->was_called('node --login'), 'login called';
};

subtest 'login verifies correct iscsiadm arguments' => sub {
    my ($mgr, $runner) = make_manager(
        'discovery'    => '',
        'node --login' => '',
    );

    $mgr->login('iqn.test:vm-100-disk-0');

    # Find the login call in the call log
    my ($login_call) = grep { $_->{sig} eq 'node --login' } @{ $runner->calls_made };
    ok $login_call, 'login call found in log';

    my @cmd = @{ $login_call->{cmd} };
    my %arg_map;
    for my $i (0..$#cmd) {
        if ($cmd[$i] =~ /^--/) {
            $arg_map{$cmd[$i]} = $cmd[$i+1] if $i+1 <= $#cmd;
        }
    }

    is $arg_map{'--targetname'}, 'iqn.test:vm-100-disk-0', '--targetname arg';
    is $arg_map{'--portal'},     '10.0.0.1',               '--portal arg';
};

subtest 'login dies on iscsiadm failure' => sub {
    my ($mgr, $runner) = make_manager(
        'discovery'    => '',
        'node --login' => { _error => 'iscsiadm: Could not login' },
    );

    eval { $mgr->login('iqn.test') };
    like $@, qr/iSCSI login failed/, 'dies on login failure';
};

subtest 'login is idempotent: skips iscsiadm --login when already logged in' => sub {
    my $target = 'iqn.2009-10.com.osnexus:pool:vm-100-disk-0';
    my ($mgr, $runner) = make_manager(
        'session' => "tcp: [1] 10.0.0.1:3260,1 $target (non-flash)\n",
    );

    my $rc = $mgr->login($target);
    is $rc, 1,                               'returns 1';
    ok !$runner->was_called('node --login'), 'iscsiadm --login not called when already logged in';
};

subtest 'login requires target_iqn' => sub {
    my ($mgr) = make_manager();
    eval { $mgr->login('') };
    like $@, qr/target_iqn.*required/i, 'dies with empty target_iqn';
};

# ---------------------------------------------------------------------------
# 5. logout
# ---------------------------------------------------------------------------

subtest 'logout invokes iscsiadm logout' => sub {
    my ($mgr, $runner) = make_manager('node --logout' => '');

    my $rc = $mgr->logout('iqn.test:vol');
    is $rc, 1, 'returns 1 on success';
    ok $runner->was_called('node --logout'), 'logout command issued';
};

subtest 'logout returns 0 on failure (non-fatal)' => sub {
    my ($mgr, $runner) = make_manager(
        'node --logout' => { _error => 'iscsiadm: No matching sessions' },
    );

    my $rc = $mgr->logout('iqn.test:vol');
    is $rc, 0, 'returns 0 without dying';
};

subtest 'logout requires target_iqn' => sub {
    my ($mgr) = make_manager();
    eval { $mgr->logout('') };
    like $@, qr/target_iqn.*required/i, 'dies with empty target_iqn';
};

# ---------------------------------------------------------------------------
# 6. is_logged_in
# ---------------------------------------------------------------------------

subtest 'is_logged_in returns 1 when IQN present in session list' => sub {
    my $target = 'iqn.2009-10.com.osnexus:pool:vm-100-disk-0';
    my ($mgr, $runner) = make_manager(
        'session' => "tcp: [1] 10.0.0.1:3260,1 $target (non-flash)\n",
    );

    is $mgr->is_logged_in($target), 1, 'returns 1 for active session';
};

subtest 'is_logged_in returns 0 when IQN absent from session list' => sub {
    my ($mgr, $runner) = make_manager(
        'session' => "tcp: [1] 10.0.0.1:3260,1 iqn.2009-10.com.osnexus:pool:vm-999-disk-0\n",
    );

    is $mgr->is_logged_in('iqn.2009-10.com.osnexus:pool:vm-100-disk-0'), 0,
        'returns 0 when not in session list';
};

subtest 'a snapshot session does not count as a login to its parent' => sub {
    my $iqn = 'iqn.2009-10.com.osnexus:pool:vm-100-disk-0';
    my ($mgr) = make_manager(session => "tcp: [1] 10.0.0.1:3260,1 ${iqn}_snap1 (non-flash)\n");
    ok !$mgr->is_logged_in($iqn), 'parent is offline';
    ok $mgr->is_logged_in("${iqn}_snap1"), 'snapshot is online';
};

subtest 'is_logged_in returns 0 when no sessions at all' => sub {
    my ($mgr, $runner) = make_manager(
        'session' => { _error => 'iscsiadm: No active sessions' },
    );

    is $mgr->is_logged_in('iqn.test'), 0, 'returns 0 when sessions command fails';
};

subtest 'is_logged_in requires target_iqn' => sub {
    my ($mgr) = make_manager();
    eval { $mgr->is_logged_in('') };
    like $@, qr/target_iqn.*required/i, 'dies with empty target_iqn';
};

# ---------------------------------------------------------------------------
# 7. device_path
# ---------------------------------------------------------------------------

subtest 'device_path returns stable by-path string' => sub {
    my ($mgr) = make_manager();

    my $path = $mgr->device_path('iqn.2009-10.com.osnexus:pool:vm-100-disk-0');
    is $path,
       '/dev/disk/by-path/ip-10.0.0.1:3260-iscsi-iqn.2009-10.com.osnexus:pool:vm-100-disk-0-lun-0',
       'correct by-path string for LUN 0';
};

subtest 'device_path accepts explicit lun number' => sub {
    my ($mgr) = make_manager();
    my $path = $mgr->device_path('iqn.test', 1);
    like $path, qr/-lun-1$/, 'lun number appended';
};

subtest 'device_path uses default 3260 when portal omits port' => sub {
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal => '10.0.0.1',
    );
    my $path = $mgr->device_path('iqn.test');
    like $path, qr{/ip-10\.0\.0\.1:3260-iscsi-}, 'default port 3260 used';
};

subtest 'device_path honors explicit portal port' => sub {
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal => '10.0.0.1:3261',
    );
    my $path = $mgr->device_path('iqn.test');
    like $path, qr{/ip-10\.0\.0\.1:3261-iscsi-}, 'configured port embedded';
};

subtest 'device_path uses standard port when portal includes :3260' => sub {
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal => '10.0.0.1:3260',
    );
    my $path = $mgr->device_path('iqn.test');
    like $path, qr{/ip-10\.0\.0\.1:3260-iscsi-}, 'host:3260 round-trips correctly';
};

subtest 'device_path follows unbracketed IPv6 udev names' => sub {
    for my $case (
        ['2001:db8::10',            '2001:db8::10:3260'],
        ['[2001:db8::10]:3261',     '2001:db8::10:3261'],
        ['[::ffff:192.0.2.1]:3261', '::ffff:192.0.2.1:3261'],
    ) {
        my ($portal, $address) = @$case;
        my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(portal => $portal);
        is $mgr->device_path('iqn.test', 0),
            "/dev/disk/by-path/ip-$address-iscsi-iqn.test-lun-0", $portal;
    }
};

subtest 'device_path requires target_iqn' => sub {
    my ($mgr) = make_manager();
    eval { $mgr->device_path('') };
    like $@, qr/target_iqn.*required/i, 'dies with empty target_iqn';
};

# ---------------------------------------------------------------------------
# 8. wait_for_logout
# ---------------------------------------------------------------------------

subtest 'wait_for_logout returns 1 immediately when not logged in' => sub {
    my ($mgr, $runner) = make_manager(
        # session command fails = no sessions
        'session' => { _error => 'iscsiadm: No active sessions' },
    );

    my $rc = $mgr->wait_for_logout('iqn.test', 10);
    is $rc, 1, 'returns 1 when already logged out';
    is $runner->call_count_for('session'), 1, 'session checked once';
};

subtest 'wait_for_logout returns 1 after session disappears' => sub {
    # Simulate: first check shows session active, second check shows it gone.
    my $call_count = 0;
    my $target = 'iqn.test:vm-100-disk-0';

    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal   => '10.0.0.1',
        _sysfs_root => "$Bin/no-sysfs",
        _run_cmd => sub {
            $call_count++;
            if ($call_count == 1) {
                # First call to 'session' — session still active
                return "tcp: [1] 10.0.0.1:3260,1 $target\n";
            } else {
                # Second call — session gone
                die "iscsiadm: No active sessions\n";
            }
        },
    );

    my $rc = $mgr->wait_for_logout($target, 10);
    is $rc, 1, 'returns 1 once session disappears';
    is $call_count, 2, 'polled twice';
};

subtest 'wait_for_logout returns 0 on timeout' => sub {
    my $target = 'iqn.test:persistent-vol';
    my $runner = Test::QuantaStor::MockCmdRunner->new(responses => {
        'session' => "tcp: [1] 10.0.0.1:3260,1 $target\n",
    });
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal   => '10.0.0.1',
        _sysfs_root => "$Bin/no-sysfs",
        _run_cmd => $runner->as_coderef,
        _sleep   => sub { },
    );

    my $rc = $mgr->wait_for_logout($target, 2);
    is $rc, 0, 'returns 0 on timeout';
};

subtest 'wait_for_logout requires target_iqn' => sub {
    my ($mgr) = make_manager();
    eval { $mgr->wait_for_logout('') };
    like $@, qr/target_iqn.*required/i, 'dies with empty target_iqn';
};

# ---------------------------------------------------------------------------
# 8b. wait_for_device
# ---------------------------------------------------------------------------

subtest 'wait_for_device returns 1 when path exists immediately' => sub {
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal       => '10.0.0.1',
        _path_exists => sub { 1 },
    );
    is $mgr->wait_for_device('iqn.test', 0, 10), 1, 'returns 1 on first check';
};

subtest 'wait_for_device returns 1 once path appears mid-poll' => sub {
    my $checks = 0;
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal       => '10.0.0.1',
        _path_exists => sub { $checks++; $checks >= 3 ? 1 : 0 },
        _sleep       => sub { },
    );

    is $mgr->wait_for_device('iqn.test', 0, 10), 1, 'returns 1 once path appears';
    is $checks, 3, 'polled three times before success';
};

subtest 'wait_for_device returns 0 on timeout' => sub {
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal       => '10.0.0.1',
        _path_exists => sub { 0 },
        _sleep       => sub { },
    );

    is $mgr->wait_for_device('iqn.test', 0, 3), 0, 'returns 0 after timeout';
};

subtest 'wait_for_device requires target_iqn' => sub {
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(portal => '10.0.0.1');
    eval { $mgr->wait_for_device('') };
    like $@, qr/target_iqn.*required/i, 'dies with empty target_iqn';
};

# ---------------------------------------------------------------------------
# 9. rescan
# ---------------------------------------------------------------------------

subtest 'rescan issues iscsiadm --rescan when session is active' => sub {
    my ($mgr, $runner) = make_manager(
        'session'        => "tcp: [1] 10.0.0.1:3260,1 iqn.test:vol (non-flash)\n",
        'node --rescan'  => '',
    );

    my $rc = $mgr->rescan('iqn.test:vol');

    ok $rc, 'rescan returns 1 on success';
    ok $runner->was_called('node --rescan'), 'iscsiadm --rescan was issued';
};

subtest 'rescan passes correct targetname and portal' => sub {
    my ($mgr, $runner) = make_manager(
        'session'       => "tcp: [1] 10.0.0.1:3260,1 iqn.test:vol (non-flash)\n",
        'node --rescan' => '',
    );

    $mgr->rescan('iqn.test:vol');

    my ($call) = grep { $_->{sig} eq 'node --rescan' } @{ $runner->calls_made };
    ok $call, 'rescan call found';
    my @cmd = @{ $call->{cmd} };
    ok grep({ $_ eq '--targetname' } @cmd), '--targetname flag present';
    ok grep({ $_ eq 'iqn.test:vol' } @cmd), 'correct target IQN passed';
    ok grep({ $_ eq '--portal' }     @cmd), '--portal flag present';
    ok grep({ $_ eq '10.0.0.1' }    @cmd), 'correct portal passed';
};

subtest 'rescan returns 0 without issuing command when not logged in' => sub {
    my ($mgr, $runner) = make_manager(
        'session' => { _error => 'iscsiadm: No active sessions.' },
    );

    my $rc = $mgr->rescan('iqn.test:vol');

    is $rc, 0, 'returns 0 when not logged in';
    ok !$runner->was_called('node --rescan'), 'iscsiadm --rescan not called';
};

subtest 'rescan returns 0 on iscsiadm failure (non-fatal)' => sub {
    my ($mgr, $runner) = make_manager(
        'session'       => "tcp: [1] 10.0.0.1:3260,1 iqn.test:vol (non-flash)\n",
        'node --rescan' => { _error => 'iscsiadm: error rescanning' },
    );

    my $rc = $mgr->rescan('iqn.test:vol');

    is $rc, 0, 'returns 0 on rescan failure';
};

subtest 'rescan requires target_iqn' => sub {
    my ($mgr) = make_manager();
    eval { $mgr->rescan('') };
    like $@, qr/target_iqn.*required/i, 'dies on missing target_iqn';
};

# ---------------------------------------------------------------------------
# 10. Logger injection
# ---------------------------------------------------------------------------

subtest 'logger receives messages during login' => sub {
    my @entries;
    my $runner = Test::QuantaStor::MockCmdRunner->new(responses => {
        'discovery'    => '',
        'node --login' => '',
    });
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal   => '10.0.0.1',
        _sysfs_root => "$Bin/no-sysfs",
        _run_cmd => $runner->as_coderef,
        logger   => sub { push @entries, [@_] },
    );

    $mgr->login('iqn.test');

    ok scalar @entries > 0, 'logger was called';
    my @levels = map { $_->[0] } @entries;
    ok grep { $_ eq 'info' || $_ eq 'debug' } @levels, 'log level is info or debug';
};

# ---------------------------------------------------------------------------
# 9. Multipath
# ---------------------------------------------------------------------------

my $MP_IQN  = 'iqn.2009-10.com.osnexus:pool:vm-100-disk-0';
my $MP_WWID = '362000000e773a0fc00fefb16ec9af814';

# Two portals for our target, one for an unrelated target, one IPv6 portal.
my $SENDTARGETS = join "\n",
    "10.0.0.1:3260,1 $MP_IQN",
    "10.0.1.1:3260,1 $MP_IQN",
    "10.0.0.1:3260,1 iqn.2009-10.com.osnexus:pool:vm-200-disk-0",
    "[fd00::1]:3260,1 $MP_IQN",
    '';

sub make_mp_manager {
    my (%args) = @_;
    my $runner = Test::QuantaStor::MockCmdRunner->new(responses => $args{responses} // {});
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal       => '10.0.0.1',
        _sysfs_root  => "$Bin/no-sysfs",
        _run_cmd     => $runner->as_coderef,
        _sleep       => sub { },
        _path_exists => $args{path_exists} // sub { 1 },
        _portal_reachable => $args{reachable} // sub { 1 },
    );
    return ($mgr, $runner);
}

# Portals passed to every 'iscsiadm -m node ... --<action>' call, in order.
sub portals_for {
    my ($runner, $action) = @_;
    my @p;
    for my $c (@{ $runner->calls_made }) {
        my @cmd = @{ $c->{cmd} };
        next unless grep { $_ eq "--$action" } @cmd;
        for my $i (0 .. $#cmd - 1) { push @p, $cmd[$i + 1] if $cmd[$i] eq '--portal' }
    }
    return @p;
}

subtest 'sysfs sessions prefer persistent portals and fall back on incomplete trees' => sub {
    my $root = tempdir(CLEANUP => 1);
    my $write = sub {
        my ($dir, $file, $value) = @_;
        make_path("$root/class/$dir");
        open my $fh, '>', "$root/class/$dir/$file" or die $!;
        print $fh "$value\n";
        close $fh or die $!;
    };
    for my $sid (1, 2, 3) {
        $write->("iscsi_session/session$sid", 'targetname', $sid == 2 ? "${MP_IQN}_snap" : $MP_IQN);
    }
    my $conn = 'iscsi_connection/connection1:0';
    $write->($conn, 'persistent_address', '10.0.0.1');
    $write->($conn, 'persistent_port', 3261);
    $write->($conn, 'address', '10.0.0.2');
    $write->($conn, 'port', 3260);
    $write->('iscsi_connection/connection3:0', 'address', 'fd00::3');
    $write->('iscsi_connection/connection3:0', 'port', 3262);
    my $calls = 0;
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal => '10.0.0.1', _sysfs_root => $root,
        _run_cmd => sub { $calls++; return "tcp: [4] 10.0.0.4:3260,1 $MP_IQN\n" },
    );
    is_deeply [$mgr->sessions($MP_IQN)],
        [{ sid => 1, portal => '10.0.0.1:3261' }, { sid => 3, portal => '[fd00::3]:3262' }],
        'exact target with persistent and current addresses';
    is $calls, 0, 'no iscsiadm';
    $write->('iscsi_session/session2', 'targetname', '(null)');
    is_deeply [$mgr->sessions($MP_IQN)], [{ sid => 4, portal => '10.0.0.4:3260' }],
        'unassigned target name falls back to iscsiadm';
    $write->('iscsi_session/session2', 'targetname', "${MP_IQN}_snap");
    unlink "$root/class/iscsi_connection/connection3:0/address" or die $!;
    is_deeply [$mgr->sessions($MP_IQN)], [{ sid => 4, portal => '10.0.0.4:3260' }],
        'incomplete sysfs does not hide sessions';
};

subtest 'login_all probes live TCP listeners again after a path switch' => sub {
    # Bind both ports so no other process can take the non-listening one.
    my $bind = sub {
        IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Proto => 'tcp') or die $@;
    };
    my ($a, $b) = ($bind->(), $bind->());
    listen($a, 2) or die $!;
    my ($pa, $pb) = map { '127.0.0.1:' . $_->sockport } ($a, $b);
    my $runner = Test::QuantaStor::MockCmdRunner->new(responses => {
        discovery => ["$pa,1 $MP_IQN\n$pb,1 $MP_IQN\n$pa,1 iqn.next\n", "$pb,1 iqn.next\n"],
    });
    my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
        portal => $pa, _run_cmd => $runner->as_coderef, _sysfs_root => "$Bin/no-sysfs",
    );
    my $wait = IO::Select->can('can_write');
    my @pending;
    no warnings 'redefine';
    local *IO::Select::can_write = sub {
        push @pending, $_[0]->count;
        return $wait->(@_);
    };
    is $mgr->login_all($MP_IQN), 1, 'only listening path used';
    is $pending[0], 2, 'both nonblocking connections submitted before the first wait';
    @pending = ();
    close $a;
    listen($b, 2) or die $!;
    is eval { $mgr->login_all('iqn.next') }, 1, 'second disk follows failover' or diag $@;
    is_deeply \@pending, [1, 1], 'probed the cached dead portal, then the fresh one';
    is $runner->call_count_for('discovery'), 2, 'one fresh SendTargets after cached failure';
    is_deeply [portals_for($runner, 'login')], [$pa, $pb], 'no stale positive or negative probes';
};

subtest 'a writable socket with zero SO_ERROR still needs a peer' => sub {
    require Errno;
    my ($mgr) = make_manager();
    for my $errno (0, Errno::EINPROGRESS()) {
        my $sock = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Proto => 'tcp') or die $@;
        no warnings 'redefine';
        local *IO::Socket::IP::new = sub { $! = $errno; $sock };
        is_deeply $mgr->_probe_portals('127.0.0.1:3260'), {}, "unconnected socket, errno $errno";
    }
};

subtest 'an immediate IPv6 route failure is not a reachable portal' => sub {
    # A UDP connect checks the local route without sending any packets.
    socket(my $check, Socket::AF_INET6(), Socket::SOCK_DGRAM(), 0)
        or plan skip_all => "IPv6 unavailable: $!";
    my $addr = Socket::inet_pton(Socket::AF_INET6(), '2001:db8::1');
    plan skip_all => 'host does not report an unreachable IPv6 route'
        if connect($check, Socket::pack_sockaddr_in6(3260, $addr)) || !$!{ENETUNREACH};
    my ($mgr) = make_manager();
    my $portal = '[2001:db8::1]:3260';
    ok !$mgr->_probe_portals($portal)->{$portal}, 'no login on an unconnected socket';
};

subtest 'discovery shares other advertised targets but never a missing target' => sub {
    my ($mgr, $runner) = make_mp_manager(responses => { discovery => $SENDTARGETS });
    $mgr->discover_portals($MP_IQN);
    is_deeply [$mgr->discover_portals('iqn.2009-10.com.osnexus:pool:vm-200-disk-0')],
        ['10.0.0.1:3260'], 'another disk in the same discovery';
    is $runner->call_count_for('discovery'), 1, 'shared discovery';
    eval { $mgr->discover_portals('iqn.missing', tries => 1) };
    like $@, qr/no portals/, 'missing target retries discovery';
    is $runner->call_count_for('discovery'), 2, 'no negative caching';
};

subtest 'sessions parses only this target, IPv4 and IPv6' => sub {
    my ($mgr) = make_mp_manager(responses => { session => join "\n",
        "tcp: [3] 10.0.0.1:3260,1 $MP_IQN (non-flash)",
        "tcp: [4] 10.0.0.1:3260,1 iqn.2009-10.com.osnexus:pool:vm-200-disk-0 (non-flash)",
        "tcp: [7] [fd00::1]:3260,1 $MP_IQN (non-flash)", '' });
    is_deeply [ $mgr->sessions($MP_IQN) ],
        [ { sid => 3, portal => '10.0.0.1:3260' }, { sid => 7, portal => '[fd00::1]:3260' } ],
        'two sessions for the target, unrelated target ignored';
};

subtest 'sessions returns empty when iscsiadm reports none' => sub {
    my ($mgr) = make_mp_manager(responses => { session => { _error => 'No active sessions' } });
    is scalar($mgr->sessions($MP_IQN)), 0, 'no sessions';
};

subtest 'discover_portals returns every portal for the target only' => sub {
    my ($mgr) = make_mp_manager(responses => { discovery => $SENDTARGETS });
    is_deeply [ $mgr->discover_portals($MP_IQN) ],
        [ '10.0.0.1:3260', '10.0.1.1:3260', '[fd00::1]:3260' ], 'sorted, deduplicated';
};

subtest 'discover_portals retries, then dies when nothing is advertised' => sub {
    my ($mgr, $runner) = make_mp_manager(responses => { discovery => '' });
    eval { $mgr->discover_portals($MP_IQN, tries => 3) };
    like $@, qr/no portals found/, 'dies';
    is $runner->call_count_for('discovery'), 3, 'tried 3 times';
};

subtest 'login_all logs in on every portal' => sub {
    my ($mgr, $runner) = make_mp_manager(responses => {
        discovery => $SENDTARGETS, session => { _error => 'No active sessions' } });
    is $mgr->login_all($MP_IQN), 3, '3 paths up';
    is_deeply [ sort(portals_for($runner, 'login')) ],
        [ '10.0.0.1:3260', '10.0.1.1:3260', '[fd00::1]:3260' ], 'one login per portal';
};

subtest 'login_all is idempotent: skips portals that already have a session' => sub {
    my ($mgr, $runner) = make_mp_manager(responses => {
        discovery => $SENDTARGETS,
        session   => "tcp: [3] 10.0.0.1:3260,1 $MP_IQN (non-flash)\n"
                   . "tcp: [5] 10.0.1.1:3260,1 $MP_IQN (non-flash)\n"
                   . "tcp: [7] [fd00::1]:3260,1 $MP_IQN (non-flash)\n",
    });
    is $mgr->login_all($MP_IQN), 3, 'all 3 paths counted as up';
    is scalar(portals_for($runner, 'login')), 0, 'no login issued';
};

subtest 'concurrent iscsiadm login counts as an active path' => sub {
    for my $err ('Command failed (rc=15)', 'command failed: exit code 15') {
        my ($mgr, $runner) = make_mp_manager(responses => {
            discovery      => $SENDTARGETS,
            'node --login' => { _error => $err },
        });
        is eval { $mgr->login($MP_IQN) }, 1, "single path: $err" or diag $@;
        is eval { $mgr->login_all($MP_IQN) }, 3, "all advertised paths: $err" or diag $@;
        is $runner->call_count_for('node --login'), 4, 'login attempted on each path';
    }
};

subtest 'login_all succeeds when some paths fail' => sub {
    my ($mgr, $runner) = make_mp_manager(responses => {
        discovery      => $SENDTARGETS,
        session        => { _error => 'No active sessions' },
        'node --login' => [ { _error => 'iscsiadm: No route to host' }, '', '' ],
    });
    is $mgr->login_all($MP_IQN), 2, '2 of 3 paths up';
    $mgr->login_all('iqn.2009-10.com.osnexus:pool:vm-200-disk-0');
    is $runner->call_count_for('discovery'), 2, 'login error invalidates the other target too';
};

subtest 'a cached login failure refreshes only the missing paths' => sub {
    my ($a, $b, $c) = qw(10.0.0.1:3260 10.0.1.1:3260 10.0.1.2:3260);
    my ($mgr, $runner) = make_mp_manager(responses => {
        discovery => ["$a,1 iqn.first\n$a,1 $MP_IQN\n$b,1 $MP_IQN\n", "$a,1 $MP_IQN\n$c,1 $MP_IQN\n"],
        session => ['', "tcp: [1] $a,1 $MP_IQN\n"],
        'node --login' => ['', { _error => 'exit code 19' }, ''],
    });
    $mgr->discover_portals('iqn.first');
    is $mgr->login_all($MP_IQN), 2, 'both current paths up';
    is_deeply [portals_for($runner, 'login')], [$a, $b, $c], 'no duplicate login on the surviving path';
};

subtest 'login_all dies when every path fails' => sub {
    my ($mgr) = make_mp_manager(responses => {
        discovery      => $SENDTARGETS,
        session        => { _error => 'No active sessions' },
        'node --login' => { _error => 'iscsiadm: No route to host' },
    });
    eval { $mgr->login_all($MP_IQN) };
    like $@, qr/all logins failed/, 'dies';
};

subtest 'login_all skips portals that do not accept a connection' => sub {
    my ($mgr, $runner) = make_mp_manager(
        responses => { discovery => $SENDTARGETS, session => { _error => 'No active sessions' } },
        reachable => sub { $_[0] ne '10.0.1.1:3260' },
    );
    is $mgr->login_all($MP_IQN), 2, '2 reachable paths up';
    is_deeply [ sort(portals_for($runner, 'login')) ], [ '10.0.0.1:3260', '[fd00::1]:3260' ],
        'no login attempted on the unreachable portal';
};

subtest 'portal_reachable probes the configured portal, default port 3260' => sub {
    for my $case (['10.0.0.1', '10.0.0.1:3260'], ['10.0.0.1:3261', '10.0.0.1:3261'], ['[fd00::1]:3260', '[fd00::1]:3260'], ['fd00::1', '[fd00::1]:3260']) {
        my ($portal, $want) = @$case;
        my @probed;
        my $mgr = PVE::Storage::QuantaStor::ISCSIManager->new(
            portal => $portal, _run_cmd => sub { '' },
            _portal_reachable => sub { push @probed, $_[0]; 0 });
        ok !$mgr->portal_reachable, "$portal: probe result returned";
        is_deeply \@probed, [$want], "$portal: probed $want";
    }
};

subtest 'login_all dies when no portal is reachable' => sub {
    my ($mgr, $runner) = make_mp_manager(
        responses => { discovery => $SENDTARGETS, session => { _error => 'No active sessions' } },
        reachable => sub { 0 },
    );
    eval { $mgr->login_all($MP_IQN) };
    like $@, qr/not reachable/, 'dies naming the cause';
    is scalar(portals_for($runner, 'login')), 0, 'no login attempted';
};

subtest 'default reachability probe: listening port yes, closed port no' => sub {
    require IO::Socket::IP;
    my $l = IO::Socket::IP->new(LocalHost => '127.0.0.1', LocalPort => 0, Listen => 1)
        or plan skip_all => "cannot listen: $@";
    my $port = $l->sockport;
    ok  PVE::Storage::QuantaStor::ISCSIManager::_default_portal_reachable("127.0.0.1:$port"), 'listening';
    close $l;
    ok !PVE::Storage::QuantaStor::ISCSIManager::_default_portal_reachable("127.0.0.1:$port"), 'closed';
    ok !PVE::Storage::QuantaStor::ISCSIManager::_default_portal_reachable('garbage'), 'unparsable';
};

subtest 'login_all falls back to single-portal login when discovery fails' => sub {
    my ($mgr, $runner) = make_mp_manager(responses => {
        discovery => { _error => 'iscsiadm: connection refused' },
        session   => [ { _error => 'No active sessions' } ],
    });
    ok $mgr->login_all($MP_IQN), 'logged in';
    is_deeply [ portals_for($runner, 'login') ], [ '10.0.0.1' ], 'configured portal only';
};

subtest 'logout_all logs out every active session' => sub {
    my ($mgr, $runner) = make_mp_manager(responses => { session =>
        "tcp: [3] 10.0.0.1:3260,1 $MP_IQN (non-flash)\ntcp: [5] 10.0.1.1:3260,1 $MP_IQN (non-flash)\n" });
    $mgr->logout_all($MP_IQN);
    is_deeply [ portals_for($runner, 'logout') ], [ '10.0.0.1:3260', '10.0.1.1:3260' ],
        'both sessions logged out, no discovery needed';
    ok !$runner->was_called('discovery'), 'no discovery';
};

subtest 'rescan_all rescans each session by id' => sub {
    my ($mgr, $runner) = make_mp_manager(responses => { session =>
        "tcp: [3] 10.0.0.1:3260,1 $MP_IQN (non-flash)\ntcp: [5] 10.0.1.1:3260,1 $MP_IQN (non-flash)\n" });
    is $mgr->rescan_all($MP_IQN), 2, 'two sessions rescanned';
    ok $runner->was_called('session -r 3 --rescan') && $runner->was_called('session -r 5 --rescan'),
        'per-session rescan';
};

subtest 'map_path uses the dm-uuid link (independent of user_friendly_names)' => sub {
    my ($mgr) = make_mp_manager();
    is $mgr->map_path($MP_WWID), "/dev/disk/by-id/dm-uuid-mpath-$MP_WWID", 'path';
};

subtest 'add_map builds only this map and waits for it' => sub {
    my $n = 0;
    my ($mgr, $runner) = make_mp_manager(path_exists => sub { ++$n > 3 });
    ok $mgr->add_map($MP_WWID), 'map appeared';
    ok $runner->was_called("-a $MP_WWID"), 'wwid whitelisted';
    ok $runner->was_called($MP_WWID), 'map built for this wwid';
    ok !$runner->was_called('-r'), 'no host-wide multipath -r';
};

subtest 'add_map times out' => sub {
    my ($mgr) = make_mp_manager(path_exists => sub { 0 });
    is $mgr->add_map($MP_WWID, 3), 0, 'returns 0';
};

subtest 'flush_map flushes an existing map and dies if it is busy' => sub {
    my ($mgr, $runner) = make_mp_manager();
    ok $mgr->flush_map($MP_WWID), 'flushed';
    ok $runner->was_called("-f $MP_WWID"), 'multipath -f issued';

    my ($busy) = make_mp_manager(responses => { "-f $MP_WWID" => { _error => 'map in use' } });
    eval { $busy->flush_map($MP_WWID) };
    like $@, qr/still in use/, 'busy map is fatal';

    my ($none, $r2) = make_mp_manager(path_exists => sub { 0 });
    ok $none->flush_map($MP_WWID), 'no map: no-op';
    is $r2->call_count, 0, 'nothing run';
};

subtest 'resize_map asks multipathd to resize' => sub {
    my ($mgr, $runner) = make_mp_manager();
    ok $mgr->resize_map($MP_WWID), 'ok';
    ok $runner->was_called("resize map $MP_WWID"), 'multipathd resize map';
};

subtest 'resize_map detects a multipathd failure despite exit zero' => sub {
    my ($mgr) = make_mp_manager(responses => {
        "resize map $MP_WWID" => [ "fail\n", "timeout\n", "ok\n" ],
    });
    ok !$mgr->resize_map($MP_WWID), 'fail';
    ok !$mgr->resize_map($MP_WWID), 'timeout';
    ok $mgr->resize_map($MP_WWID), 'successful resize';
};

subtest 'fallback command runner reports a signalled child' => sub {
    delete local $INC{'PVE/Tools.pm'};  # force IPC::Open3 even on PVE
    local @INC = (sub { die "hidden\n" if $_[1] eq 'PVE/Tools.pm'; return }, @INC);
    eval { PVE::Storage::QuantaStor::ISCSIManager::_default_run($^X, '-e', q{kill 'TERM', $$}) };
    like $@, qr/killed by signal 15\b/, 'SIGTERM is not a successful exit';
};

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

done_testing();
