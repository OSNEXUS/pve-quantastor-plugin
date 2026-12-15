#!/usr/bin/perl
use strict;
use warnings;

use FindBin qw($Bin);
use lib "$Bin/../src/perl5";
use lib "$Bin/lib";

use Test::More;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use Test::QuantaStor::MockCmdRunner;
use PVE::Storage::QuantaStor::FCManager;

my $CLASS = 'PVE::Storage::QuantaStor::FCManager';

# ---------------------------------------------------------------------------
# Fixture: a fake /sys and /dev tree in a temp directory.
#   fc_hosts   => { host3 => '0x21000024ff0a0b0c', ... }
#   sd         => { sda => 'naa.6200000011112222333344445555aaaa', ... }
#   byid       => [ 'scsi-3620...', 'dm-uuid-mpath-3620...' ]
# ---------------------------------------------------------------------------

sub write_file {
    my ($path, $content) = @_;
    open my $fh, '>', $path or die "write $path: $!";
    print $fh $content;
    close $fh;
}

sub make_tree {
    my (%f) = @_;
    my $root  = tempdir(CLEANUP => 1);
    my $sysfs = "$root/sys";
    my $dev   = "$root/dev";
    make_path("$sysfs/class/fc_host", "$sysfs/class/scsi_host", "$sysfs/block", "$dev/disk/by-id");

    for my $h (sort keys %{ $f{fc_hosts} // {} }) {
        make_path("$sysfs/class/fc_host/$h", "$sysfs/class/scsi_host/$h");
        write_file("$sysfs/class/fc_host/$h/port_name", $f{fc_hosts}{$h} . "\n");
        write_file("$sysfs/class/scsi_host/$h/scan", '');
    }
    for my $sd (sort keys %{ $f{sd} // {} }) {
        make_path("$sysfs/block/$sd/device");
        write_file("$sysfs/block/$sd/device/wwid",   $f{sd}{$sd} . "\n");
        write_file("$sysfs/block/$sd/device/delete", '');
        write_file("$sysfs/block/$sd/device/rescan", '');
    }
    for my $link (@{ $f{byid} // [] }) {
        write_file("$dev/disk/by-id/$link", '');
    }
    return ($root, $sysfs, $dev);
}

sub make_manager {
    my ($sysfs, $dev, %runner_responses) = @_;
    my $runner = Test::QuantaStor::MockCmdRunner->new(responses => \%runner_responses);
    my $now = 0;
    my $mgr = $CLASS->new(
        _sysfs_root => $sysfs,
        _dev_root   => $dev,
        _state_dir  => "$dev/run",
        _run_cmd    => $runner->as_coderef,
        _time       => sub { $now },
        _sleep      => sub { $now += $_[0] },
    );
    return ($mgr, $runner, \$now);
}

my $DESC = '0123456789abcdef01234567';                  # 24 hex, as QuantaStor emits
my $WWID = '3' . '62000000' . $DESC;                    # Linux WWID of the NAA
my $VOL  = { id => 'vol-1', name => 'vm-100-disk-0', deviceDescriptor => $DESC };

# ---------------------------------------------------------------------------
# 1. WWPN normalisation
# ---------------------------------------------------------------------------

subtest 'normalize_wwpn accepts every common spelling' => sub {
    is $CLASS->normalize_wwpn('0x21000024FF0A0B0C'),        '21000024ff0a0b0c', 'sysfs 0x form';
    is $CLASS->normalize_wwpn('21:00:00:24:ff:0a:0b:0c'),   '21000024ff0a0b0c', 'colon form';
    is $CLASS->normalize_wwpn(" 21000024ff0a0b0c\n"),       '21000024ff0a0b0c', 'whitespace trimmed';
    eval { $CLASS->normalize_wwpn('21000024ff') };
    like $@, qr/not a 16-digit WWPN/, 'short value rejected';
    eval { $CLASS->normalize_wwpn('') };
    like $@, qr/required/, 'empty rejected';
};

# ---------------------------------------------------------------------------
# 2. Initiator identity
# ---------------------------------------------------------------------------

subtest 'initiator_ids returns every HBA port WWPN, sorted and normalised' => sub {
    my ($root, $sysfs, $dev) = make_tree(
        fc_hosts => { host5 => '0x21000024ff0a0b0d', host3 => '0x21000024ff0a0b0c',
                      host6 => '21000024FF0A0B0D',  host7 => '0x0000000000000000' });
    write_file("$sysfs/class/fc_host/host3/port_state", "Linkdown\n");
    my ($mgr) = make_manager($sysfs, $dev);
    is_deeply [ $mgr->initiator_ids() ], [ '21000024ff0a0b0c', '21000024ff0a0b0d' ], 'unique WWPNs including standby';
    is $mgr->initiator_id(), '21000024ff0a0b0c', 'primary is the first';
};

subtest 'initiator_ids dies when the node has no FC HBA' => sub {
    my ($root, $sysfs, $dev) = make_tree();
    my ($mgr) = make_manager($sysfs, $dev);
    eval { $mgr->initiator_ids() };
    like $@, qr/no Fibre Channel HBA found/, 'actionable error';
};

# ---------------------------------------------------------------------------
# 3. Volume identity
# ---------------------------------------------------------------------------

subtest 'wwid derives the NAA-based Linux WWID from deviceDescriptor' => sub {
    my ($root, $sysfs, $dev) = make_tree();
    my ($mgr) = make_manager($sysfs, $dev);
    is $mgr->wwid($VOL), $WWID, 'wwid = 3 + 62000000 + descriptor';
    is $mgr->wwid({ deviceDescriptor => uc $DESC }), $WWID, 'descriptor case folded';
    ok $mgr->is_exported($VOL), 'is_exported true with descriptor';
    ok !$mgr->is_exported({ iqn => 'iqn.x' }), 'is_exported false without descriptor';
    eval { $mgr->wwid({ name => 'v', deviceDescriptor => 'abc' }) };
    like $@, qr/no 24-character deviceDescriptor/, 'bad descriptor rejected';
};

subtest 'volume_device_path prefers the multipath map, falls back to single path' => sub {
    my ($root, $sysfs, $dev) = make_tree(byid => [ "scsi-$WWID", "dm-uuid-mpath-$WWID" ]);
    my ($mgr) = make_manager($sysfs, $dev);
    is $mgr->volume_device_path($VOL), "$dev/disk/by-id/dm-uuid-mpath-$WWID", 'multipath map wins';
    ok $mgr->is_attached($VOL), 'attached';

    unlink "$dev/disk/by-id/dm-uuid-mpath-$WWID";
    is $mgr->volume_device_path($VOL), "$dev/disk/by-id/scsi-$WWID", 'single path when no map';

    unlink "$dev/disk/by-id/scsi-$WWID";
    is $mgr->volume_device_path($VOL), "$dev/disk/by-id/scsi-$WWID", 'expected path reported when absent';
    ok !$mgr->is_attached($VOL), 'not attached';
};

# ---------------------------------------------------------------------------
# 4. attach / wait_for_attached
# ---------------------------------------------------------------------------

subtest 'attach rescans every FC HBA' => sub {
    my ($root, $sysfs, $dev) = make_tree(
        fc_hosts => { host3 => '0x21000024ff0a0b0c', host5 => '0x21000024ff0a0b0d' });
    my ($mgr) = make_manager($sysfs, $dev);
    ok $mgr->attach($VOL), 'attach returns true';
    for my $h (qw(host3 host5)) {
        open my $fh, '<', "$sysfs/class/scsi_host/$h/scan" or die $!;
        my $c = do { local $/; <$fh> };
        is $c, '- - -', "$h scanned with wildcard";
    }
};

subtest 'attach is a no-op when the LUN is already visible' => sub {
    my ($root, $sysfs, $dev) = make_tree(
        fc_hosts => { host3 => '0x21000024ff0a0b0c' }, byid => [ "scsi-$WWID" ]);
    my ($mgr) = make_manager($sysfs, $dev);
    ok $mgr->attach($VOL), 'returns true';
    open my $fh, '<', "$sysfs/class/scsi_host/host3/scan" or die $!;
    my $c = do { local $/; <$fh> };
    is $c, '', 'no scan issued';
};

subtest 'wait_for_attached polls until the by-id link appears' => sub {
    my ($root, $sysfs, $dev) = make_tree(fc_hosts => { host3 => '0x21000024ff0a0b0c' });
    my $polls = 0;
    my $mgr = $CLASS->new(
        _sysfs_root => $sysfs, _dev_root => $dev,
        _path_exists => sub { ++$polls >= 3 ? 1 : 0 },
        _sleep => sub { },
    );
    ok $mgr->wait_for_attached($VOL, 10), 'device appeared';
    ok $polls >= 3, 'polled more than once';

    my ($never) = make_manager($sysfs, $dev);
    ok !$never->wait_for_attached($VOL, 3), 'timeout returns false';
};

# ---------------------------------------------------------------------------
# 5. detach / wait_for_detached
# ---------------------------------------------------------------------------

subtest 'detach flushes the multipath map and deletes each SCSI path' => sub {
    my ($root, $sysfs, $dev) = make_tree(
        fc_hosts => { host3 => '0x21000024ff0a0b0c' },
        sd   => { sdb => "naa.62000000$DESC", sdc => "naa.62000000$DESC", sda => 'naa.6200000000000000000000000000ffff' },
        byid => [ "dm-uuid-mpath-$WWID" ]);
    my ($mgr, $runner) = make_manager($sysfs, $dev);
    ok $mgr->detach($VOL), 'something was detached';
    ok $runner->was_called("-f $WWID"), 'multipath -f <wwid> issued';
    for my $sd (qw(sdb sdc)) {
        open my $fh, '<', "$sysfs/block/$sd/device/delete" or die $!;
        is scalar(do { local $/; <$fh> }), '1', "$sd deleted";
    }
    open my $fh, '<', "$sysfs/block/sda/device/delete" or die $!;
    is scalar(do { local $/; <$fh> }), '', 'unrelated LUN untouched';
};

subtest 'detach without a multipath map skips the flush' => sub {
    my ($root, $sysfs, $dev) = make_tree(sd => { sdb => "naa.62000000$DESC" });
    my ($mgr, $runner) = make_manager($sysfs, $dev);
    ok $mgr->detach($VOL), 'detached';
    is $runner->call_count, 0, 'no multipath command';
};

subtest 'detach is a no-op when nothing is attached' => sub {
    my ($root, $sysfs, $dev) = make_tree();
    my ($mgr, $runner) = make_manager($sysfs, $dev);
    is $mgr->detach($VOL), 0, 'returns 0';
    is $runner->call_count, 0, 'no commands';
};

subtest 'wait_for_detached returns once paths and links are gone' => sub {
    my ($root, $sysfs, $dev) = make_tree(sd => { sdb => "naa.62000000$DESC" }, byid => [ "scsi-$WWID" ]);
    my ($mgr) = make_manager($sysfs, $dev);
    ok !$mgr->wait_for_detached($VOL, 4), 'times out while the path remains';
    unlink "$dev/disk/by-id/scsi-$WWID";
    ok !$mgr->wait_for_detached($VOL, 4), 'still attached while /sys/block entry remains';
    unlink "$sysfs/block/sdb/device/wwid";
    ok $mgr->wait_for_detached($VOL, 4), 'gone';
};

# ---------------------------------------------------------------------------
# 6. rescan_volume
# ---------------------------------------------------------------------------

subtest 'rescan_volume rescans each path and resizes the multipath map' => sub {
    my ($root, $sysfs, $dev) = make_tree(
        sd => { sdb => "naa.62000000$DESC", sdc => "naa.62000000$DESC" },
        byid => [ "dm-uuid-mpath-$WWID" ]);
    my ($mgr, $runner) = make_manager($sysfs, $dev);
    ok $mgr->rescan_volume($VOL), 'rescan ok';
    for my $sd (qw(sdb sdc)) {
        open my $fh, '<', "$sysfs/block/$sd/device/rescan" or die $!;
        is scalar(do { local $/; <$fh> }), '1', "$sd rescanned";
    }
    ok $runner->was_called("resize map $WWID"), 'multipathd resize map issued';

    for my $reply (qw(fail timeout)) {
        my ($failed) = make_manager($sysfs, $dev, "resize map $WWID" => "$reply\n");
        is $failed->rescan_volume($VOL), 0, "multipathd '$reply' fails resize even with exit status zero";
    }
};

subtest 'rescan_volume is a no-op when the LUN is not attached' => sub {
    my ($root, $sysfs, $dev) = make_tree();
    my ($mgr, $runner) = make_manager($sysfs, $dev);
    is $mgr->rescan_volume($VOL), 0, 'returns 0';
    is $runner->call_count, 0, 'no commands';
};

subtest 'contract helpers' => sub {
    my ($root, $sysfs, $dev) = make_tree();
    my ($mgr) = make_manager($sysfs, $dev);
    is $mgr->transport_name, 'fc', 'transport_name';
    like $mgr->missing_device_hint, qr/zoning/, 'hint mentions zoning';
};

# ---------------------------------------------------------------------------
# add_map: an HA standby node maps the LUN a moment after the owner
# ---------------------------------------------------------------------------

sub target_port {
    my ($sysfs, $id, $vendor, $model, $wwid) = @_;
    my $rp = "$sysfs/class/fc_remote_ports/rport-1:0-$id";
    make_path($rp);
    write_file("$rp/roles", "FCP Target\n");
    write_file("$rp/port_state", "Online\n");
    write_file("$rp/port_name", "0x500000000000000$id\n");
    return unless defined $vendor;
    my $lun = "$rp/device/target1:0:$id/1:0:$id:0";
    make_path($lun);
    write_file("$lun/vendor", "$vendor \n");
    write_file("$lun/model", "$model \n");
    write_file("$lun/wwid", ($wwid // 'naa.6000000012345678') . "\n");
    return $lun;
}

sub make_map {
    my ($sysfs, $dev, @slaves) = @_;
    make_path("$sysfs/block/dm-0/dm", "$sysfs/block/dm-0/slaves");
    write_file("$sysfs/block/dm-0/dm/uuid", "mpath-$WWID\n");
    write_file("$sysfs/block/dm-0/diskseq", "42\n");
    write_file("$dev/dm-0", '');
    symlink("../../dm-0", "$dev/disk/by-id/dm-uuid-mpath-$WWID") or die $!;
    symlink("../../$_", "$sysfs/block/dm-0/slaves/$_") or die $! for @slaves;
}

subtest 'add_map keeps rescanning for delayed HA standby paths' => sub {
    for my $delay (0, 3, 5.4, 5.6, 7.5, 10.6, 12, 20) {
        my ($root, $sysfs, $dev) = make_tree(fc_hosts => { host1 => '0x21000024ff0a0b0c' });
        for my $id (0 .. 3) {
            target_port($sysfs, $id, $delay >= 12 && $id >= 2 ? undef : 'OSNEXUS', 'QUANTASTOR');
        }
        my ($mgr, undef, $now) = make_manager($sysfs, $dev);
        my $claim_at;
        $mgr->{_write_file} = sub {
            return unless $_[0] =~ m{/host1/scan$};
            # The link has recovered by the first rescan.
            write_file("$_/port_state", "Online\n") for glob("$sysfs/class/fc_remote_ports/rport-*");
            # ACL application alone doesn't discover a path. Only a scan does.
            for my $id (0 .. ($$now < $delay ? 1 : 3)) {
                my $sd = (qw(sda sdb sdc sdd))[$id];
                make_path("$sysfs/block/$sd/device");
                write_file("$sysfs/block/$sd/device/wwid", "naa.62000000$DESC\n");
                target_port($sysfs, $id, 'OSNEXUS', 'QUANTASTOR', "naa.62000000$DESC");
            }
            $claim_at //= $$now + 2 if $$now >= $delay;
        };
        $mgr->attach($VOL);
        make_map($sysfs, $dev, qw(sda sdb));
        if ($delay == 7.5) {
            write_file("$sysfs/class/fc_remote_ports/rport-1:0-3/port_state", "Blocked\n");
        }
        # multipathd claims the new paths later than SCSI discovery.
        $mgr->{_sleep} = sub {
            $$now += $_[0];
            return unless defined $claim_at && $$now >= $claim_at && !-e "$sysfs/block/dm-0/slaves/sdc";
            symlink("../../$_", "$sysfs/block/dm-0/slaves/$_") or die $! for qw(sdc sdd);
        };
        my @warnings;
        $mgr->{logger} = sub { push @warnings, $_[1] if $_[0] eq 'warning' };
        ok $mgr->add_map($WWID), "map available with ${delay}s standby delay";
        if ($delay == 20) {
            cmp_ok $$now, '<', $delay, 'first activation capped before standby ACL';
            like $warnings[0], qr/has 2 of 4 paths/, 'warn about the short map';
            # A late ACL on an existing login does not trigger a kernel scan.
            my ($again, $runner) = make_manager($sysfs, $dev);
            @{$again}{qw(_time _sleep _write_file)} = @{$mgr}{qw(_time _sleep _write_file)};
            $$now = 30;
            $again->attach($VOL);
            ok $again->add_map($WWID), 'reactivated while still attached';
            ok $runner->was_called($WWID), 'rebuilt the map after rescanning';
            cmp_ok $$now, '<', 35, 'waited only for dm to claim the new paths';
        }
        my @slaves = glob("$sysfs/block/dm-0/slaves/sd*");
        is scalar(@slaves), 4, "all four dm paths at return (${delay}s delay, t=$$now)";
        cmp_ok $$now, '<', 30, 'did not wait for timeout' unless $delay == 20;
    }
};

subtest 'unrelated zoning costs one bounded discovery window per map' => sub {
    for my $extra (1, 2) {
        my ($root, $sysfs, $dev) = make_tree(fc_hosts => { host1 => '0x21000024ff0a0b0c' },
            sd => { map { $_ => "naa.62000000$DESC" } qw(sda sdb sdc sdd) });
        make_map($sysfs, $dev, qw(sda sdb sdc sdd));
        target_port($sysfs, $_, 'OSNEXUS', 'QUANTASTOR', "naa.62000000$DESC") for 0 .. 3;
        target_port($sysfs, $_, $extra == 1 ? undef : 'OSNEXUS', 'QUANTASTOR') for 4 .. 3 + $extra;
        my ($mgr, undef, $now) = make_manager($sysfs, $dev);
        my (@log, @scans);
        $mgr->{logger} = sub { push @log, $_[1] if $_[0] eq 'warning' };
        $mgr->{_write_file} = sub { push @scans, $$now if $_[0] =~ m{/scan$} };
        ok $mgr->add_map($WWID), 'usable map returned';
        cmp_ok $scans[-1], '>=', 12, 'rescanned after standby grace period';
        cmp_ok $$now, '<=', 16, "$extra extra port(s), t=$$now";
        is scalar(@log), 1, 'one warning';
        like $log[0], qr/500000000000000$_/, "missing port $_ identified" for 4 .. 3 + $extra;
        unlike $log[0], qr/500000000000000[0-3]/, 'presenting ports not blamed';

        # PVE constructs a new manager on every activation.
        my ($again, $runner, $elapsed) = make_manager($sysfs, $dev);
        $again->{logger} = $mgr->{logger};
        ok $again->add_map($WWID), 'reactivated';
        is $$elapsed, 0, 'no wait for known non-presenting ports';
        is $runner->call_count_for($WWID), 1, 'recheck missing ports once, even on an empty target';
        write_file("$sysfs/block/dm-0/diskseq", "43\n");
        $again->add_map($WWID);
        cmp_ok $$elapsed, '>=', 12, 'replacement map needs fresh discovery';
        unlink "$sysfs/block/dm-0/slaves/sdd" or die $!;
        my $before = $$elapsed;
        $again->add_map($WWID);
        cmp_ok $$elapsed, '>', $before, 'a missing dm slave disables the shortcut';
    }
};

subtest 'blocked partner ports still count during link recovery' => sub {
    my ($root, $sysfs, $dev) = make_tree(fc_hosts => { host1 => '0x21000024ff0a0b0c' },
        sd => { map { $_ => "naa.62000000$DESC" } qw(sda sdb) });
    make_map($sysfs, $dev, qw(sda sdb));
    target_port($sysfs, $_, 'OSNEXUS', 'QUANTASTOR', "naa.62000000$DESC") for 0 .. 3;
    write_file("$sysfs/class/fc_remote_ports/rport-1:0-$_/port_state", "Blocked\n") for 2, 3;
    my ($mgr, undef, $now) = make_manager($sysfs, $dev);
    my @warnings;
    $mgr->{logger} = sub { push @warnings, $_[1] if $_[0] eq 'warning' };
    ok $mgr->add_map($WWID), 'owner paths remain usable';
    is $$now, 0, 'blocked ports do not delay discovery';
    like $warnings[0], qr/has 2 of 4 paths.*5000000000000002.*5000000000000003/,
        'blocked ports named even with stale LUN entries';
};

subtest 'an offline slave on an Online port does not stall activation' => sub {
    my ($root, $sysfs, $dev) = make_tree(fc_hosts => { host1 => '0x21000024ff0a0b0c' },
        sd => { map { $_ => "naa.62000000$DESC" } qw(sda sdb sdc sdd) });
    make_map($sysfs, $dev, qw(sda sdb sdc sdd));
    target_port($sysfs, $_, 'OSNEXUS', 'QUANTASTOR', "naa.62000000$DESC") for 0 .. 2;
    my $lun = target_port($sysfs, 3, 'OSNEXUS', 'QUANTASTOR', "naa.62000000$DESC");
    write_file("$lun/state", "offline\n");
    symlink("$lun/state", "$sysfs/block/sdd/device/state") or die $!;
    for my $phase (qw(first repeat)) {
        my ($mgr, undef, $now) = make_manager($sysfs, $dev);
        my @warnings;
        $mgr->{logger} = sub { push @warnings, $_[1] if $_[0] eq 'warning' };
        ok $mgr->add_map($WWID), "$phase activation returns the usable map";
        is $$now, 0, 'no discovery wait for a known offline LUN';
        like $warnings[0], qr/has 3 of 4 paths.*5000000000000003/, 'offline port named';
    }
};

subtest 'offline dm slaves cannot satisfy the path count' => sub {
    my ($root, $sysfs, $dev) = make_tree(
        sd => { map { $_ => "naa.62000000$DESC" } qw(sda sdb sdc sdd) });
    make_map($sysfs, $dev, qw(sda sdb sdc sdd));
    write_file("$sysfs/block/sda/device/state", "running \n");
    write_file("$sysfs/block/sdc/device/state", "offline\n");
    write_file("$sysfs/block/sdd/device/state", "transport-offline\n");
    my ($mgr) = make_manager($sysfs, $dev);
    is $mgr->_map_path_count("$dev/disk/by-id/dm-uuid-mpath-$WWID", $WWID), 2,
        'count running and unknown states, not offline paths';
};

subtest 'a map without any target ports waits to the deadline and warns' => sub {
    my ($root, $sysfs, $dev) = make_tree(fc_hosts => { host1 => '0x21000024ff0a0b0c' },
        sd => { sda => "naa.62000000$DESC" });
    make_map($sysfs, $dev, 'sda');
    my ($mgr, undef, $now) = make_manager($sysfs, $dev);
    my @warnings;
    $mgr->{logger} = sub { push @warnings, $_[1] if $_[0] eq 'warning' };
    ok $mgr->add_map($WWID), 'existing map returned';
    is $$now, 30, 'empty target list cannot establish convergence';
    like $warnings[0], qr/no .*target ports/i, 'missing targets reported';
};

subtest 'slow HBA scans leave a gap and count against the deadline' => sub {
    my ($root, $sysfs, $dev) = make_tree(fc_hosts => { host1 => '0x21000024ff0a0b0c' });
    my ($mgr, undef, $now) = make_manager($sysfs, $dev);
    my @starts;
    $mgr->{_write_file} = sub { push @starts, $$now; $$now += 6 };
    $mgr->{_run_cmd} = sub { $$now += 1 };
    ok !$mgr->add_map($WWID, 37), 'no map';
    is scalar(@starts), 2, 'no room for a third scan';
    cmp_ok $starts[1] - $starts[0] - 7, '>=', 5, 'gap measured from command completion';
    is $$now, 37, 'deadline respected';
};

subtest 'a complete map needs no commands or unrelated disk reads on a shared fabric' => sub {
    my ($root, $sysfs, $dev) = make_tree(sd => {
        sda => "naa.62000000$DESC", sdb => "naa.62000000$DESC", sdc => 'naa.6000000012345678' });
    target_port($sysfs, $_, 'OSNEXUS', 'QUANTASTOR') for 0, 1;
    write_file("$sysfs/class/fc_remote_ports/rport-1:0-1/port_state", "Marginal\n");
    target_port($sysfs, 2, 'OTHER', 'ARRAY');
    make_map($sysfs, $dev, qw(sda sdb));
    my ($mgr, $runner) = make_manager($sysfs, $dev);
    is scalar($mgr->_target_ports()), 2, 'only QuantaStor ports count';
    my $read = $mgr->{_read_file};
    my $unrelated = 0;
    $mgr->{_read_file} = sub { $unrelated++ if $_[0] =~ m{/sdc/}; $read->(@_) };
    ok $mgr->add_map($WWID), 'map already complete';
    is $runner->call_count, 0, 'foreign array did not inflate expected count';
    is $unrelated, 0, 'only map slaves inspected';
    write_file("$sysfs/block/sdb/device/wwid", "naa.6000000012345678\n");
    $mgr->add_map($WWID, 1);
    ok $runner->was_called("-a $WWID"), 'foreign slave does not satisfy readiness';
};

subtest 'add_map returns with a warning when a path never appears' => sub {
    my ($root, $sysfs, $dev) = make_tree(
        fc_hosts => { host1 => '0x21000024ff0a0b0c' },
        sd       => { sdg => "naa.62000000$DESC" },
    );
    make_map($sysfs, $dev, 'sdg');
    target_port($sysfs, 0, 'OSNEXUS', 'QUANTASTOR', "naa.62000000$DESC");
    target_port($sysfs, 1, 'OSNEXUS', 'QUANTASTOR');
    my ($mgr, undef, $now) = make_manager($sysfs, $dev);
    $mgr->{_run_cmd} = sub { $$now += 1 };
    my @log;
    $mgr->{logger} = sub { push @log, [@_] };
    ok $mgr->add_map($WWID, 4), 'usable map still returned';
    is $$now, 4, 'command time counts towards the timeout';
    ok scalar(grep { $_->[1] =~ /has 1 of 2 paths/ } @log), 'missing path reported';
};

subtest 'detach deletes the SCSI devices under perl -T (vzdump runs tainted)' => sub {
    my ($root, $sysfs, $dev) = make_tree(sd => { sdk => "naa.62000000$DESC" });
    my $lib = "$Bin/../src/perl5";
    my $code = q{
        use PVE::Storage::QuantaStor::FCManager;
        my ($sysfs, $dev, $desc) = @ARGV;
        my $m = PVE::Storage::QuantaStor::FCManager->new(
            _sysfs_root => $sysfs, _dev_root => $dev, _state_dir => "$dev/run",
            _run_cmd => sub { }, _sleep => sub { },
            logger => sub { print STDERR "$_[1]\n" if $_[0] eq 'warning' });
        $m->detach({ name => 'v', deviceDescriptor => $desc });
    };
    my $out = `$^X -T -I$lib -e '$code' '$sysfs' '$dev' '$DESC' 2>&1`;
    unlike $out, qr/failed|Insecure/, 'no taint failure' or diag $out;
    open my $fh, '<', "$sysfs/block/sdk/device/delete" or die $!;
    is scalar(<$fh>), '1', 'device/delete written';
};

subtest 'by-id symlink validation fails closed on mismatched or unrecognized targets' => sub {
    my ($root, $sysfs, $dev) = make_tree();
    make_path("$sysfs/block/dm-0/dm", "$dev/mapper");
    write_file("$sysfs/block/dm-0/dm/uuid", "mpath-$WWID\n");
    write_file("$dev/dm-0", '');
    write_file("$dev/mapper/wrong-lun", '');

    my $byid = "$dev/disk/by-id/dm-uuid-mpath-$WWID";
    symlink("../../dm-0", $byid) or die $!;
    my ($mgr) = make_manager($sysfs, $dev);
    ok $mgr->is_attached($VOL), 'accepts verified dm-N symlink matching WWID';

    write_file("$sysfs/block/dm-0/dm/uuid", "mpath-362000000ffffffffffffffffffffffff\n");
    ok !$mgr->is_attached($VOL), 'rejects dm-N symlink with mismatched dm/uuid';

    unlink $byid;
    symlink("../../mapper/wrong-lun", $byid) or die $!;
    ok !$mgr->is_attached($VOL), 'rejects unrecognized non-dm/non-sd symlink target';
    eval { $mgr->volume_device_path($VOL) };
    like $@, qr/refusing to return unverified device path/, 'volume_device_path refuses existing unverified link';
};

subtest 'detach refuses to delete SCSI paths when multipath flush fails (EBUSY)' => sub {
    my ($root, $sysfs, $dev) = make_tree(
        sd   => { sdk => "naa.62000000$DESC" },
        byid => [ "dm-uuid-mpath-$WWID" ],
    );
    my ($mgr) = make_manager($sysfs, $dev,
        "-f $WWID" => { _error => 'map in use' });
    eval { $mgr->detach($VOL) };
    like $@, qr/refusing to delete paths/, 'croaks on busy multipath map';
    open my $fh, '<', "$sysfs/block/sdk/device/delete" or die $!;
    is((do { local $/; <$fh> } // ''), '', 'SCSI device/delete untouched when flush fails');

    # Even if udev by-id alias is absent, sysfs dm-* holder still triggers flush and blocks delete.
    unlink "$dev/disk/by-id/dm-uuid-mpath-$WWID";
    make_path("$sysfs/block/sdk/holders", "$sysfs/block/dm-2/dm");
    write_file("$sysfs/block/sdk/holders/dm-2", '');
    write_file("$sysfs/block/dm-2/dm/uuid", "mpath-$WWID\n");
    eval { $mgr->detach($VOL) };
    like $@, qr/refusing to delete paths/, 'flushes and aborts when sysfs holder exists without by-id alias';
};

subtest 'fallback command runner reports a signalled child' => sub {
    delete local $INC{'PVE/Tools.pm'};  # force IPC::Open3 even on PVE
    local @INC = (sub { die "hidden\n" if $_[1] eq 'PVE/Tools.pm'; return }, @INC);
    eval { PVE::Storage::QuantaStor::FCManager::_default_run($^X, '-e', q{kill 'TERM', $$}) };
    like $@, qr/killed by signal 15\b/, 'SIGTERM is not a successful exit';
};

done_testing();
