#!/usr/bin/perl
use strict;
use warnings;

use FindBin qw($Bin);
use lib "$Bin/../src/perl5";
use lib "$Bin/lib";

use Test::More;
use File::Temp qw(tempfile);
use Test::QuantaStor::MockUA;
use Test::QuantaStor::MockCmdRunner;

# ---------------------------------------------------------------------------
# PVE::Storage::Plugin is not available outside a PVE host.
# Provide a minimal stub so QuantaStorPlugin can load and 'use base' works.
# ---------------------------------------------------------------------------
{
    package PVE::Storage::Plugin;
    sub new  { my ($class, %a) = @_; return bless \%a, $class }
    sub find_free_diskname {
        my ($class, $storeid, $scfg, $vmid, $fmt) = @_;
        return "vm-${vmid}-disk-0";
    }
    sub parse_volname { die "base parse_volname should not be called in these tests" }
    1;
}

require PVE::Storage::Custom::QuantaStor;

# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

my $POOL_UUID   = 'aaaa-1111-bbbb-2222';
my $POOL_ID     = "qs-$POOL_UUID";
my $API_HOST    = '10.0.0.1';
my $PORTAL      = '10.0.0.1';
my $LOCAL_IQN   = 'iqn.1993-08.org.debian:01:testnode';
my $VOL_IQN     = 'iqn.2009-10.com.osnexus:aaaa1111:vm-100-disk-0';
my $VOL_UUID    = 'vol-uuid-0001';
my $HOST_UUID   = 'host-uuid-0001';

# Minimal storage config hash (mirrors /etc/pve/storage.cfg fields).
sub make_scfg {
    return {
        api_host   => $API_HOST,
        username   => 'admin',
        password   => 'secret',
        pool_id    => $POOL_ID,
        portal     => $PORTAL,
        ssl_verify => 0,
    };
}

# Build a pre-wired APIClient+ISCSIManager pair and inject them into the
# plugin via monkey-patching _client / _iscsi for the duration of a subtest.
sub with_mocks {
    my ($ua_responses, $cmd_responses, $test_sub) = @_;
    PVE::Storage::QuantaStor::APIClient::_reset_caches();

    # Default to a reachable, empty pool; list_images (and so find_free_diskname)
    # dies on a failed lookup. Tests override either response as needed.
    my $ua     = Test::QuantaStor::MockUA->new(responses => {
        storagePoolGet    => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
        storageVolumeEnum => [],
        %$ua_responses,
    });
    my $runner = Test::QuantaStor::MockCmdRunner->new(responses => $cmd_responses // {});

    # Override the internal factory helpers for the duration of this call.
    no warnings 'redefine';
    local *PVE::Storage::Custom::QuantaStor::_client = sub {
        return PVE::Storage::QuantaStor::APIClient->new(
            host => $API_HOST, username => 'admin', password => 'x',
            _ua => $ua,
            # Stub sleep so wait_for_session_gone polls don't pay real cost.
            _sleep => sub { },
        );
    };
    local *PVE::Storage::Custom::QuantaStor::_iscsi = sub {
        return PVE::Storage::QuantaStor::ISCSIManager->new(
            portal          => $PORTAL,
            _sysfs_root     => "$Bin/no-sysfs",
            _run_cmd        => $runner->as_coderef,
            _initiator_file => _temp_initiator_file(),
            # Pretend the by-path symlink is always present so activate_volume's
            # wait_for_device call doesn't pay real-sleep cost. Individual tests
            # override this when they want to exercise the missing-device path.
            _path_exists    => sub { 1 },
            _portal_reachable => sub { 1 },
            _sleep          => sub { },   # retry/poll loops must not pay real time
        );
    };

    $test_sub->($ua, $runner);
}

# Write a temp initiatorname.iscsi and return its path.
my $_initiator_path;
sub _temp_initiator_file {
    unless ($_initiator_path) {
        my ($fh, $path) = tempfile(UNLINK => 1);
        print $fh "InitiatorName=$LOCAL_IQN\n";
        close $fh;
        $_initiator_path = $path;
    }
    return $_initiator_path;
}

my $CLASS = 'PVE::Storage::Custom::QuantaStor';

# ---------------------------------------------------------------------------
# 1. Plugin registration
# ---------------------------------------------------------------------------

subtest 'type returns quantastor' => sub {
    is $CLASS->type(), 'quantastor', 'type is quantastor';
};

subtest 'api reports the node storage API version within 13..16' => sub {
    no warnings 'redefine';
    for my $case ([11, 13], [13, 13], [14, 14], [16, 16], [17, 16]) {
        my ($node, $want) = @$case;
        local *PVE::Storage::APIVER = sub { $node };
        is $CLASS->api(), $want, "node APIVER $node -> $want";
    }
    local *PVE::Storage::APIVER;
    is $CLASS->api(), 13, 'PVE::Storage not loaded -> 13';
};

subtest 'plugindata declares images and rootdir content' => sub {
    my $pd = $CLASS->plugindata();
    ok $pd->{content}[0]{images},  'images content type supported (VM disks)';
    ok $pd->{content}[0]{rootdir}, 'rootdir content type supported (LXC containers)';
    ok $pd->{content}[1]{images},  'images is the default content type';
    ok !$pd->{content}[1]{rootdir}, 'rootdir is not a default content type';
    ok $pd->{'sensitive-properties'}{password}, 'password marked sensitive';
};

subtest 'properties defines required fields' => sub {
    my $props = $CLASS->properties();
    for my $field (qw(api_host pool_id)) {
        ok exists $props->{$field}, "property '$field' defined";
    }
};

subtest 'options marks api_host and pool_id as fixed' => sub {
    my $opts = $CLASS->options();
    ok $opts->{api_host}{fixed}, 'api_host is fixed';
    ok $opts->{pool_id}{fixed},  'pool_id is fixed';
    ok $opts->{nodes}{optional}, 'nodes is optional';
};

subtest 'options accepts shared field (required for live/offline migration)' => sub {
    # QemuMigrate.pm classifies every non-shared volume as "local" and then
    # rejects unrecognized storage types with "storage type 'quantastor' not
    # supported". The plugin must accept `shared` so storage.cfg can carry
    # shared=1, which is what makes PVE's migration scanner skip our volumes.
    my $opts = $CLASS->options();
    ok exists $opts->{shared}, 'shared field declared in options';
    ok $opts->{shared}{optional}, 'shared is optional';
};

subtest 'on_add_hook defaults shared=1 (enables migration)' => sub {
    # On a fresh storage create, $scfg comes in without `shared`. We default
    # it to 1 so the user doesn't have to know about the migration scanner
    # requirement. Pmxcfs writes this back to storage.cfg via PVE's write
    # path (on_add_hook is called with $scfg by reference).
    my $scfg = {
        api_host => '10.0.0.1', username => 'admin', pool_id => 'p',
    };
    $CLASS->on_add_hook('qs-test', $scfg);   # no password kwarg — skips _set_password
    is $scfg->{shared}, 1, 'shared defaulted to 1';
};

subtest 'on_add_hook respects explicit shared=0' => sub {
    # If user passes -shared 0 they get exactly what they asked for, even
    # though migration won't work. Trust the user; never silently override.
    my $scfg = {
        api_host => '10.0.0.1', username => 'admin', pool_id => 'p',
        shared => 0,
    };
    $CLASS->on_add_hook('qs-test', $scfg);   # no password kwarg — skips _set_password
    is $scfg->{shared}, 0, 'explicit shared=0 preserved';
};

subtest 'on_update_hook does NOT touch shared (only the changes are passed in)' => sub {
    # On PVE 9.2 with api>=13, the base on_update_hook_full passes $update
    # (the changes only, not the full config) as the second arg to
    # on_update_hook. Overriding shared here would clobber an explicit
    # `pvesm set <id> -shared 0` the user made earlier. Legacy entries
    # without shared need a one-time `pvesm set <id> -shared 1`.
    my $update = {
        content => 'images,backup',   # an unrelated update
    };
    $CLASS->on_update_hook('qs-test', $update);
    ok !exists $update->{shared}, 'on_update_hook leaves shared alone';
};

subtest 'hooks return undef (PVE validates response.config as object)' => sub {
    # PVE's API endpoint runs:
    #   $res->{config} = $returned_config if $returned_config;
    # and validates $res->{config} as an object. A truthy scalar return
    # trips "config: type check ('object') failed". Both hooks must return
    # undef unless they have actual auto-generated props (we don't).
    my $rv1 = $CLASS->on_add_hook('qs-test',
        { api_host => '10.0.0.1', username => 'admin', pool_id => 'p' });
    is $rv1, undef, 'on_add_hook returns undef';

    my $rv2 = $CLASS->on_update_hook('qs-test', { content => 'images' });
    is $rv2, undef, 'on_update_hook returns undef';
};

subtest 'on_update_hook distinguishes an omitted password from a deletion' => sub {
    no warnings 'redefine';
    my $stored;
    local *PVE::Storage::Custom::QuantaStor::_set_password = sub { $stored = $_[1] };
    local *PVE::Storage::Custom::QuantaStor::_delete_password = sub { undef $stored };

    $CLASS->on_update_hook('qs-test', {}, password => 'new');
    is $stored, 'new', 'updates password';
    $CLASS->on_update_hook('qs-test', { shared => 1 });
    is $stored, 'new', 'unrelated update keeps password';
    $CLASS->on_update_hook('qs-test', {}, password => undef);
    is $stored, undef, 'explicit undef deletes password';
};

subtest 'client reuse tracks local credentials and TLS policy' => sub {
    no warnings 'redefine';
    my $value = 'one';
    local *PVE::Storage::Custom::QuantaStor::_get_password = sub { $value };
    my $scfg = make_scfg();
    my $client = sub { PVE::Storage::Custom::QuantaStor::_client($scfg, 'cache-test') };
    my $first = $client->();
    is $client->(), $first, 'reused on same configuration';
    $value = 'two';
    my $next = $client->();
    isnt $next, $first, 'same-length password rotation';
    $scfg->{ssl_verify} = 1;
    isnt $client->(), $next, 'TLS verification change';
};

subtest 'only path lookups use short-lived metadata; teardown resolves the current volume' => sub {
    my ($now, $gets) = (0, 0);
    with_mocks({
        storageVolumeEnum => [{ id => 'old', name => 'vm-100-disk-0', iqn => "$VOL_IQN-old",
            storagePoolId => $POOL_UUID }],
        storageVolumeGet => sub { return { id => ++$gets, iqn => "$VOL_IQN-$gets" } },
        hostGet => { id => $HOST_UUID },
        storageVolumeAclAddRemoveEx => { RestError => 'Host not found [err=5]' },
    }, { 'node --logout' => '', 'session' => '' }, sub {
        my ($ua) = @_;
        my $client = PVE::Storage::Custom::QuantaStor::_client();
        $client->{_time} = sub { $now };
        no warnings 'redefine';
        local *PVE::Storage::Custom::QuantaStor::_client = sub { $client };
        my $path = sub { scalar $CLASS->path(make_scfg(), 'vm-100-disk-0', 'qs1') };
        is scalar @{$CLASS->list_images('qs1', make_scfg())}, 1, 'original volume listed';
        like $path->(), qr/-1-lun-0$/, 'direct path lookup sees replacement after listing';
        like $path->(), qr/-1-lun-0$/, 'hot lookup';
        $now += 11;
        like $path->(), qr/-2-lun-0$/, 'expired lookup';
        eval { $CLASS->deactivate_volume('qs1', make_scfg(), 'vm-100-disk-0') };
        like $@, qr/err=5/, 'ACL removal failure propagated';
        is $ua->params_for('storageVolumeAclAddRemoveEx')->{storageVolumeList}, 3, 'fresh removal ID';
        like $path->(), qr/-4-lun-0$/, 'no stale path after teardown';
    });
};

subtest '_client identifies the invalid api_host and storage' => sub {
    no warnings 'redefine';
    local *PVE::Storage::Custom::QuantaStor::_get_password = sub { undef };
    my $scfg = make_scfg();
    $scfg->{api_host} = 'qs:8153';
    eval { PVE::Storage::Custom::QuantaStor::_client($scfg, 'qs-test') };
    is $@, "invalid api_host 'qs:8153' for storage 'qs-test'\n", 'names host and storage without a Perl location';
};

subtest '_client dies with actionable error when password is missing on local node' => sub {
    # In a PVE cluster, /etc/pve/priv/storage/ is pmxcfs-replicated but a node
    # can end up without the file (sync hiccup, manual cleanup, storage added
    # before the node joined). Without this check, every API call returns a
    # misleading QuantaStor err=26 "authentication check failed" — a common
    # support pitfall. The plugin must surface the actual cause.

    no warnings 'redefine';
    local *PVE::Storage::Custom::QuantaStor::_get_password = sub { undef };

    eval {
        PVE::Storage::Custom::QuantaStor::_client(
            {
                api_host => '10.0.0.1',
                username => 'admin',
                pool_id  => 'tank',
            },
            'qs-missing-pw',
        );
    };
    my $err = $@;

    like $err, qr/no password configured for storage 'qs-missing-pw'/,
        'mentions storage id';
    like $err, qr/on node '[^']+'/,
        'mentions the local hostname';
    like $err, qr|/etc/pve/priv/storage/qs-missing-pw\.pw|,
        'mentions the expected file path';
    like $err, qr/pvesm set qs-missing-pw -password/,
        'mentions the remediation command';
};

# ---------------------------------------------------------------------------
# 2. parse_volname
# ---------------------------------------------------------------------------

subtest 'parse_volname handles vm disk' => sub {
    my @r = $CLASS->parse_volname('vm-100-disk-0');
    is $r[0], 'images',       'vtype = images';
    is $r[1], 'vm-100-disk-0','name';
    is $r[2], '100',           'vmid';
    ok !$r[5],                 'not a base image';
    is $r[6], 'raw',           'format = raw';
};

subtest 'parse_volname handles base disk' => sub {
    my @r = $CLASS->parse_volname('base-100-disk-0');
    is $r[1], 'base-100-disk-0', 'name';
    ok $r[5],                    'isBase = true';
};

subtest 'parse_volname handles base/vm clone path' => sub {
    my @r = $CLASS->parse_volname('base-100-disk-0/vm-101-disk-0');
    is $r[1], 'vm-101-disk-0',   'child name';
    is $r[3], 'base-100-disk-0', 'basename';
    is $r[4], '100',             'basevmid';
};

subtest 'parse_volname dies on invalid name' => sub {
    eval { $CLASS->parse_volname('not-a-valid-name') };
    like $@, qr/unable to parse/, 'dies on invalid volname';
};

# ---------------------------------------------------------------------------
# 3. status
# ---------------------------------------------------------------------------

subtest 'status returns pool size data' => sub {
    with_mocks(
        { storagePoolGet => { id => $POOL_UUID, size => 2048, freeSpace => 1024 } },
        {},
        sub {
            my ($ua) = @_;
            my ($total, $free, $used, $active) = $CLASS->status('qs1', make_scfg(), {});
            is $total,  2048, 'total';
            is $free,   1024, 'free';
            is $used,   1024, 'used';
            is $active, 1,    'active';
        }
    );
};

subtest 'status consumes the activation pool response once' => sub {
    my $calls = 0;
    with_mocks({
        storagePoolGet => sub { return { id => $POOL_UUID, size => 10, freeSpace => ++$calls } },
        hostGet => { id => $HOST_UUID },
    }, {}, sub {
        my ($scfg, $cache) = (make_scfg(), {});
        $CLASS->activate_storage('qs1', $scfg, $cache);
        is_deeply [$CLASS->status('qs1', $scfg, $cache)], [10, 1, 9, 1], 'same poll';
        is_deeply [$CLASS->status('qs1', $scfg, $cache)], [10, 2, 8, 1], 'fresh next poll';
    });
};

subtest 'status returns zeros and inactive on API error' => sub {
    with_mocks(
        { storagePoolGet => { _http_error => '500 Server Error' } },
        {},
        sub {
            my ($total, $free, $used, $active) = $CLASS->status('qs1', make_scfg(), {});
            is $active, 0, 'inactive on error';
            is $total,  0, 'total is 0 on error';
        }
    );
};

# ---------------------------------------------------------------------------
# 4. list_images
# ---------------------------------------------------------------------------

subtest 'list_volumes uses one listing and classifies by guest type in requested order' => sub {
    no warnings 'once';
    local *PVE::Cluster::get_vmlist = sub { return { ids => { 100 => { type => 'lxc' } } } };
    my $calls = 0;
    with_mocks({ storageVolumeEnum => sub {
        $calls++;
        return [ { id => 'a', name => 'vm-100-disk-0', storagePoolId => $POOL_UUID },
                 { id => 'b', name => 'subvol-200-disk-0', storagePoolId => $POOL_UUID } ];
    } }, {}, sub {
        my $vols = $CLASS->list_volumes('qs1', make_scfg(), undef, [qw(images rootdir)]);
        is_deeply [map { "$_->{vmid}:$_->{content}" } @$vols], ['200:images', '100:rootdir'],
            'an orphan subvol is an image; an LXC disk is rootdir';
        is_deeply $CLASS->list_volumes('qs1', make_scfg(), undef, undef), [], 'no implicit types';
        is $calls, 1, 'one enum';
    });
};

subtest 'list_images scopes prefixed clones and preserves their volids' => sub {
    my @queries;
    my $clone = { id => 'a', name => 'p-vm-100-disk-0', storagePoolId => $POOL_UUID };
    my $foreign = { %$clone, id => 'b', storagePoolId => 'other' };
    my $scoped = [$clone];
    with_mocks({ storageVolumeEnum => sub {
        my $names = $_[0]->{storageVolumeList};
        push @queries, $names;
        return defined $names ? $scoped : [$foreign, $clone];
    } }, {}, sub {
        my $vid = 'qs1:base-99-disk-0/vm-100-disk-0';
        my $scfg = { %{ make_scfg() }, volume_prefix => 'p-' };
        my $vols = $CLASS->list_images('qs1', $scfg, undef, [$vid, 'other:vm-101-disk-0']);
        is_deeply [map { $_->{volid} } @$vols], [$vid], 'local filtering preserves clone ID';
        is_deeply \@queries, [$clone->{name}], 'one prefixed lookup';

        @queries = ();
        $scoped = [$foreign];
        $vols = $CLASS->list_images('qs1', $scfg, undef, [$vid]);
        is_deeply [map { $_->{volid} } @$vols], [$vid], 'recovers the clone in our pool';
        is_deeply \@queries, [$clone->{name}, undef], 'a foreign match does not count';
    });
};

subtest 'list_images replaces partial batches when an ambiguous name is omitted' => sub {
    my @names = map { "p-vm-$_-disk-0" } 100 .. 150;
    my @ids = map { "qs1:vm-$_-disk-0" } 100 .. 150;
    my @queries;
    with_mocks({ storageVolumeEnum => sub {
        my $filter = $_[0]->{storageVolumeList};
        push @queries, $filter;
        return [] if defined $filter && $filter eq $names[-1];
        # The first disk was deleted before the full listing.
        my @rows = defined $filter ? split(/,/, $filter) : @names[1 .. 50];
        return [map { { id => "id-$_", name => $_, storagePoolId => $POOL_UUID } } @rows];
    } }, {}, sub {
        my $scfg = { %{ make_scfg() }, volume_prefix => 'p-' };
        my $vols = $CLASS->list_images('qs1', $scfg, undef, \@ids);
        is_deeply [sort map { $_->{volid} } @$vols], [@ids[1 .. 50]], 'full listing replaces both batches';
        is_deeply \@queries, [join(',', @names[0 .. 49]), $names[-1], undef], 'one full retry after second batch';
    });
};

subtest 'list_images recovers later batches when a filtered reply includes an extra row' => sub {
    my @names = map { "vm-$_-disk-0" } 100 .. 159;
    my @ids = map { "qs1:$_" } @names;
    my @queries;
    with_mocks({ storageVolumeEnum => sub {
        my $filter = $_[0]->{storageVolumeList};
        push @queries, $filter;
        my @rows = defined $filter ? split(/,/, $filter) : @names;
        push @rows, 'vm-999-disk-0';
        return [map { { id => "id-$_", name => $_, storagePoolId => $POOL_UUID } } @rows];
    } }, {}, sub {
        my $vols = $CLASS->list_images('qs1', make_scfg(), undef, [@ids, 'qs1:vm-9999-disk-0']);
        is_deeply [sort map { $_->{volid} } @$vols], \@ids, 'only requested images that still exist';
        is_deeply \@queries, [join(',', @names[0 .. 49]), undef], 'restarts with a full listing';
    });
};

subtest 'list_images returns volumes for the configured pool' => sub {
    with_mocks(
        {
            storageVolumeEnum => [
                { id => 'v1', name => 'vm-100-disk-0', size => 10240,
                  storagePoolId => $POOL_UUID, isSnapshot => '0' },
                { id => 'v2', name => 'vm-101-disk-0', size => 20480,
                  storagePoolId => $POOL_UUID, isSnapshot => '0' },
                { id => 'v3', name => 'vm-200-disk-0', size => 5120,
                  storagePoolId => 'other-pool',  isSnapshot => '0' },
            ],
        },
        {},
        sub {
            my $res = $CLASS->list_images('qs1', make_scfg(), undef, undef, {});
            is scalar @$res, 2, 'only 2 volumes from our pool';
            my @names = sort map { $_->{volid} } @$res;
            is $names[0], 'qs1:vm-100-disk-0', 'first volid';
            is $names[1], 'qs1:vm-101-disk-0', 'second volid';
        }
    );
};

subtest 'list_images filters by vmid' => sub {
    with_mocks(
        {
            storageVolumeEnum => [
                { id => 'v1', name => 'vm-100-disk-0', size => 10240,
                  storagePoolId => $POOL_UUID, isSnapshot => '0' },
                { id => 'v2', name => 'vm-101-disk-0', size => 20480,
                  storagePoolId => $POOL_UUID, isSnapshot => '0' },
            ],
        },
        {},
        sub {
            my $res = $CLASS->list_images('qs1', make_scfg(), 100, undef, {});
            is scalar @$res, 1,                'filtered to 1 volume';
            is $res->[0]{vmid}, 100,            'vmid matches';
        }
    );
};

subtest 'list_images excludes snapshots' => sub {
    with_mocks(
        {
            storageVolumeEnum => [
                { id => 'v1', name => 'vm-100-disk-0', size => 10240,
                  storagePoolId => $POOL_UUID, isSnapshot => '0' },
                { id => 's1', name => 'vm-100-disk-0_snap1', size => 10240,
                  storagePoolId => $POOL_UUID, isSnapshot => '1' },
            ],
        },
        {},
        sub {
            my $res = $CLASS->list_images('qs1', make_scfg(), undef, undef, {});
            is scalar @$res, 1, 'snapshot excluded';
            is $res->[0]{volid}, 'qs1:vm-100-disk-0', 'only the base volume';
        }
    );
};

subtest 'list_images resolves plain pool name to UUID via pool_get' => sub {
    with_mocks(
        {
            storagePoolGet    => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
            storageVolumeEnum => [
                { id => 'v1', name => 'vm-100-disk-0', size => 10240,
                  storagePoolId => $POOL_UUID, isSnapshot => '0' },
                { id => 'v2', name => 'vm-200-disk-0', size => 5120,
                  storagePoolId => 'other-uuid', isSnapshot => '0' },
            ],
        },
        {},
        sub {
            my ($ua) = @_;
            my $scfg = { %{make_scfg()}, pool_id => 'pve-test-pool' };
            my $res  = $CLASS->list_images('qs1', $scfg, undef, undef, {});
            is scalar @$res, 1,                    'only volume from matching pool returned';
            is $res->[0]{volid}, 'qs1:vm-100-disk-0', 'correct volume';
            ok $ua->was_called('storagePoolGet'),   'pool_get called to resolve pool name';
        }
    );
};

# ---------------------------------------------------------------------------
# 5. path
# ---------------------------------------------------------------------------

subtest 'path returns by-path device string' => sub {
    with_mocks(
        { storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN, lun => 0 } },
        {},
        sub {
            my ($path, $vmid, $vtype) = $CLASS->path(make_scfg(), 'vm-100-disk-0', 'qs1');
            like $path, qr{/dev/disk/by-path/ip-.*-iscsi-.*-lun-0}, 'by-path format';
            is $vmid,  100,      'vmid extracted';
            is $vtype, 'images', 'vtype = images';
        }
    );
};

subtest 'path always uses lun-0 regardless of API lun field' => sub {
    with_mocks(
        { storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN, lun => 1 } },
        {},
        sub {
            my ($path) = $CLASS->path(make_scfg(), 'vm-100-disk-0', 'qs1');
            like $path, qr{-lun-0$}, 'lun-0 even when API returns lun=1';
        }
    );
};

subtest 'path resolves a snapshot to its own volume' => sub {
    with_mocks(
        { storageVolumeGet => { id => 'snap-vol-uuid', iqn => "$VOL_IQN-snap" } },
        {},
        sub {
            my ($ua) = @_;
            my ($path) = $CLASS->path(make_scfg(), 'vm-100-disk-0', 'qs1', 'vzdump');
            is $ua->params_for('storageVolumeGet')->{storageVolume},
                'vm-100-disk-0_vzdump', 'looked up the snapshot volume';
            like $path, qr{-iscsi-\Q$VOL_IQN-snap\E-lun-0$}, 'path of the snapshot LUN';
        }
    );
};

subtest 'path returns undef device for missing volume (delete preflight)' => sub {
    # PVE's delete API calls path() BEFORE vdisk_free for vtype/ownervm checks.
    # If the volume is already gone (idempotent free path), path() must not
    # die — it must return undef device + parsed metadata so the call chain
    # continues to free_image's fast-return.
    with_mocks(
        {
            storageVolumeGet => { RestError =>
                'Specified StorageVolume object vm-100-disk-0 could not be found. [err=5]' },
        },
        {},
        sub {
            my ($path, $vmid, $vtype) = $CLASS->path(make_scfg(), 'vm-100-disk-0', 'qs1');
            is $path,  undef,    'no device path for missing volume';
            is $vmid,  100,      'vmid still derived from volname';
            is $vtype, 'images', 'vtype still images';
        }
    );
};

# ---------------------------------------------------------------------------
# 6. volume_size_info
# ---------------------------------------------------------------------------

subtest 'volume_size_info keeps the HTTP timeout for short PVE probes' => sub {
    no warnings qw(redefine once);
    local *PVE::Storage::Custom::QuantaStor::_get_password = sub { undef };
    local *PVE::Storage::QuantaStor::APIClient::volume_get = sub {
        is $_[0]->_ua->timeout, 120, 'EFI disk probe uses the normal client timeout';
        return { size => 4096 };
    };
    $CLASS->volume_size_info(make_scfg(), 'qs1', 'vm-100-disk-0', 3);
};

subtest 'volume_size_info returns size in bytes' => sub {
    with_mocks(
        { storageVolumeGet => { id => $VOL_UUID, name => 'vm-100-disk-0', size => 10737418240 } },
        {},
        sub {
            my $size = $CLASS->volume_size_info(make_scfg(), 'qs1', 'vm-100-disk-0');
            is $size, 10737418240, 'size in bytes';

            my ($sz, $fmt, $used, $parent) =
                $CLASS->volume_size_info(make_scfg(), 'qs1', 'vm-100-disk-0');
            is $sz,  10737418240, 'size in list context';
            is $fmt, 'raw',       'format is raw';
        }
    );
};

# ---------------------------------------------------------------------------
# 7. activate_storage
# ---------------------------------------------------------------------------

subtest 'activate_storage verifies connectivity and registers host' => sub {
    with_mocks(
        {
            storagePoolGet => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
            hostGet        => { RestError => 'Failed to locate host with IQN' },
            hostAdd        => { obj => { id => $HOST_UUID } },
        },
        {},
        sub {
            my ($ua) = @_;
            my $rc = $CLASS->activate_storage('qs1', make_scfg(), {});
            is $rc, 1, 'returns 1';
            ok $ua->was_called('storagePoolGet'), 'pool connectivity checked';
            ok $ua->was_called('hostAdd'),        'new host registered';
        }
    );
};

subtest 'activate_storage is idempotent when host exists' => sub {
    with_mocks(
        {
            storagePoolGet => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
            hostGet        => { id => $HOST_UUID, name => 'pve-node' },
        },
        {},
        sub {
            my ($ua) = @_;
            $CLASS->activate_storage('qs1', make_scfg(), {});
            ok !$ua->was_called('hostAdd'), 'hostAdd not called for existing host';
        }
    );
};

# hostGet fields as returned by a QuantaStor 6.9 appliance (trimmed).
sub host_get_reply {
    my ($name) = @_;
    return {
        id               => $HOST_UUID,
        name             => $name,
        description      => 'Registered by Proxmox VE QuantaStor plugin',
        initiatorPortList => [ { iqn => 'iqn.1993-08.org.debian:01:44929f852f9b', type => 13 } ],
    };
}

subtest 'activation rechecks host ownership and repairs a disappeared host' => sub {
    my $lookups = 0;
    with_mocks({
        hostGet => sub { return ++$lookups == 1 ? { id => 'old' } : { RestError => 'Failed to locate host' } },
        hostAdd => { obj => { id => 'new' } },
        storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN },
        storageVolumeAclAddRemoveEx => {},
        storageVolumeAclEnum => [ { hostId => 'old', storageVolumeId => $VOL_UUID } ],
    }, { 'session' => '', 'discovery' => '', 'node --login' => '' }, sub {
        my ($ua) = @_;
        my ($scfg, $cache) = (make_scfg(), {});
        $CLASS->activate_storage('qs1', $scfg, $cache);
        $CLASS->activate_volume('qs1', $scfg, 'vm-100-disk-0', undef, $cache);
        is $lookups, 1, 'ACL check reuses verified host within this call';
        $CLASS->activate_storage('qs1', $scfg, {});
        ok $ua->was_called('hostAdd'), 'next activation re-registers missing host';
    });
};

subtest 'activate_storage accepts the host this node registered' => sub {
    with_mocks(
        {
            storagePoolGet => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
            hostGet        => host_get_reply(Sys::Hostname::hostname() . '-pve'),
        },
        {},
        sub {
            my ($ua) = @_;
            is $CLASS->activate_storage('qs1', make_scfg(), {}), 1, 'activates';
            ok !$ua->was_called('hostAdd'), 'no re-registration';
        }
    );
};

subtest 'activate_storage refuses an IQN another node registered' => sub {
    with_mocks(
        {
            storagePoolGet => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
            hostGet        => host_get_reply('other-node-pve'),
        },
        {},
        sub {
            my ($ua) = @_;
            eval { $CLASS->activate_storage('qs1', make_scfg(), {}) };
            like $@, qr/registered on QuantaStor as host 'other-node-pve'/, 'names the other host';
            like $@, qr/\Q'Storage only works on one cluster at a time'\E/, 'points at troubleshooting';
            like $@, qr/qs host-modify --host=other-node-pve --hostname=\S+-pve/, 'gives the rename command';
            ok !$ua->was_called('hostAdd'), 'no registration';
        }
    );
};

# Two nodes with the same hostname share one host entry; after one is renamed,
# renaming that entry would take it from the other node.
subtest 'activate_storage on a renamed node sharing a host gives the remove command' => sub {
    my $reply = host_get_reply('other-node-pve');
    push @{ $reply->{initiatorPortList} }, { iqn => $LOCAL_IQN, type => 13 };
    with_mocks(
        {
            storagePoolGet => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
            hostGet        => $reply,
        },
        {},
        sub {
            my ($ua) = @_;
            eval { $CLASS->activate_storage('qs1', make_scfg(), {}) };
            like $@, qr/\Qqs host-initiator-remove --host=other-node-pve --iqn=$LOCAL_IQN\E/,
                'gives the remove command';
            unlike $@, qr/host-modify/, 'does not suggest renaming the shared host';
            ok !$ua->was_called('hostAdd'), 'no registration';
        }
    );
};

subtest 'activate_storage catches a shared host registered during hostAdd' => sub {
    my $reply = host_get_reply('other-node-pve');
    push @{ $reply->{initiatorPortList} }, { iqn => $LOCAL_IQN, type => 13 };
    my $added = 0;
    with_mocks(
        {
            hostGet => sub { $added ? $reply : { RestError => 'Failed to locate host' } },
            hostAdd => sub { $added++; return { RestError => 'already exists [err=9]' } },
        },
        {},
        sub {
            eval { $CLASS->activate_storage('qs1', make_scfg(), {}) };
            like $@, qr/\Qqs host-initiator-remove --host=other-node-pve --iqn=$LOCAL_IQN\E/,
                'remove only this initiator';
            unlike $@, qr/host-modify/, 'never rename the shared host';
            is $added, 1, 'no second registration';
        }
    );
};

subtest 'activate_storage leaves an admin-named host alone' => sub {
    with_mocks(
        {
            storagePoolGet => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
            hostGet        => host_get_reply('esx-lab-07'),
        },
        {},
        sub {
            is $CLASS->activate_storage('qs1', make_scfg(), {}), 1, 'activates';
        }
    );
};

# An unreadable listing must not look empty: find_free_diskname would then
# hand out a name that already exists.
subtest 'get_identity returns the pool UUID' => sub {
    for my $case (['pool-1', 'pool-1', 'pool name resolves to its UUID'],
                  [$POOL_ID, $POOL_UUID, 'qs- prefixed id resolves with the prefix stripped']) {
        my ($pool_id, $asked, $label) = @$case;
        with_mocks(
            { storagePoolGet => { id => $POOL_UUID, name => 'pool-1' } },
            {},
            sub {
                my ($ua) = @_;
                is $CLASS->get_identity({ %{ make_scfg() }, pool_id => $pool_id }, 'qs1'), $POOL_UUID, $label;
                is $CLASS->get_identity({ %{ make_scfg() }, pool_id => $pool_id }, 'qs1'), $POOL_UUID, 'cached';
                is $ua->request_count, 1, 'one pool request';
                is $ua->params_for('storagePoolGet')->{storagePool}, $asked, "looked up '$asked'";
            }
        );
    }
};

subtest 'get_identity dies when the pool lookup fails' => sub {
    with_mocks(
        { storagePoolGet => { _http_error => '500 Server Error' } },
        {},
        sub {
            eval { $CLASS->get_identity(make_scfg(), 'qs1') };
            like $@, qr/storagePoolGet/, 'error surfaces instead of a bogus id';
        }
    );
};

subtest 'list_images dies when the pool lookup fails' => sub {
    with_mocks(
        { storagePoolGet => { _http_error => '500 Server Error' } },
        {},
        sub {
            my ($ua) = @_;
            eval { $CLASS->list_images('qs1', make_scfg(), 100, undef, {}) };
            like $@, qr/storagePoolGet/, 'pool lookup error surfaces';
            ok !$ua->was_called('storageVolumeEnum'), 'did not fall back to an unfiltered listing';
        }
    );
};

subtest 'list_images dies when the volume enum fails' => sub {
    with_mocks(
        { storageVolumeEnum => { RestError => 'Internal error [err=1]' } },
        {},
        sub {
            eval { $CLASS->list_images('qs1', make_scfg(), 100, undef, {}) };
            like $@, qr/storageVolumeEnum/, 'enum error surfaces instead of an empty list';
        }
    );
};

# ---------------------------------------------------------------------------
# 8. alloc_image / free_image
# ---------------------------------------------------------------------------

subtest 'alloc_image creates volume and returns volname' => sub {
    with_mocks(
        { storageVolumeCreate => { id => $VOL_UUID, name => 'vm-100-disk-0' } },
        {},
        sub {
            my ($ua) = @_;
            my $name = $CLASS->alloc_image('qs1', make_scfg(), 100, 'raw', undef, 10240);
            ok defined $name, 'returns a name';
            like $name, qr/^vm-100-disk-/, 'name has correct prefix';
            ok $ua->was_called('storageVolumeCreate'), 'create API called';

            my $params = $ua->params_for('storageVolumeCreate');
            is $params->{provisionableId}, $POOL_UUID, 'pool UUID passed (qs- stripped)';
            is $params->{thinProvisioned}, 'true', 'thin provisioned by default (sparse unset)';
        }
    );
};

subtest 'alloc_image honors sparse 0 (thick provisioning opt-out)' => sub {
    with_mocks(
        { storageVolumeCreate => { id => $VOL_UUID, name => 'vm-100-disk-0' } },
        {},
        sub {
            my ($ua) = @_;
            my $scfg = { %{ make_scfg() }, sparse => 0 };
            $CLASS->alloc_image('qs1', $scfg, 100, 'raw', undef, 10240);
            my $params = $ua->params_for('storageVolumeCreate');
            is $params->{thinProvisioned}, 'false', 'thick provisioning requested';
        }
    );
};

# A just-created volume can be missing from the enum find_free_diskname reads,
# so an auto-picked name may already exist; QuantaStor refuses it with err=9.
my $EXISTS_ERR = 'A storage volume with the specified name already exists on storage pool. [err=9]';

subtest 'alloc_image moves to the next disk number when an auto-picked name exists' => sub {
    my @tried;
    with_mocks(
        {
            storageVolumeCreate => sub {
                my ($params) = @_;
                push @tried, $params->{name};
                return @tried < 3 ? { RestError => $EXISTS_ERR } : { id => $VOL_UUID };
            },
        },
        {},
        sub {
            my $name = $CLASS->alloc_image('qs1', make_scfg(), 100, 'raw', undef, 10240);
            is_deeply \@tried, [qw(vm-100-disk-0 vm-100-disk-1 vm-100-disk-2)],
                'tried consecutive disk numbers';
            is $name, 'vm-100-disk-2', 'returned the name that was created';
        }
    );
};

subtest 'alloc_image does not rename a caller-chosen name that exists' => sub {
    my $calls = 0;
    with_mocks(
        { storageVolumeCreate => sub { $calls++; return { RestError => $EXISTS_ERR } } },
        {},
        sub {
            eval { $CLASS->alloc_image('qs1', make_scfg(), 100, 'raw', 'vm-100-cloudinit', 4096) };
            like $@, qr/err=9/, 'existing caller-chosen name surfaces as an error';
            is $calls, 1, 'no retry under a different name';
        }
    );
};

subtest 'alloc_image gives up after the name budget' => sub {
    my $calls = 0;
    with_mocks(
        { storageVolumeCreate => sub { $calls++; return { RestError => $EXISTS_ERR } } },
        {},
        sub {
            no warnings 'once';   # fully-qualified knob referenced once here
            local $PVE::Storage::Custom::QuantaStor::ALLOC_NAME_ATTEMPTS = 3;
            eval { $CLASS->alloc_image('qs1', make_scfg(), 100, 'raw', undef, 10240) };
            like $@, qr/err=9/, 'surfaces the final error';
            is $calls, 3, 'stopped at the configured attempt budget';
        }
    );
};

subtest 'alloc_image does not retry other create failures' => sub {
    my $calls = 0;
    with_mocks(
        { storageVolumeCreate => sub { $calls++; return { RestError => 'Insufficient space in pool [err=12]' } } },
        {},
        sub {
            eval { $CLASS->alloc_image('qs1', make_scfg(), 100, 'raw', undef, 10240) };
            like $@, qr/err=12/, 'error surfaces as-is';
            is $calls, 1, 'failed fast';
        }
    );
};

subtest 'alloc_image rejects non-raw format' => sub {
    eval { $CLASS->alloc_image('qs1', make_scfg(), 100, 'qcow2', undef, 1024) };
    like $@, qr/unsupported format/, 'dies on qcow2';
};

subtest 'alloc_image rejects wrong vmid in name' => sub {
    eval { $CLASS->alloc_image('qs1', make_scfg(), 100, 'raw', 'vm-999-disk-0', 1024) };
    like $@, qr/illegal name/, 'dies on mismatched vmid';
};

subtest 'free_image logs out and deletes volume with cascade+force' => sub {
    with_mocks(
        {
            storageVolumeGet        => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet                 => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeDelete     => { status => 'ok' },
        },
        { 'node --logout' => '', 'session' => { _error => 'no sessions' } },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0);
            ok $ua->was_called('storageVolumeDelete'), 'volume deleted';
            ok $runner->was_called('node --logout'),   'iSCSI logout called';

            # free_image must request destructive semantics now that APIClient
            # defaults to safe — otherwise child snapshots would block the
            # delete and PVE would think it succeeded with the volume still live.
            my $p = $ua->params_for('storageVolumeDelete');
            is $p->{deleteOptions}, 4, 'cascade requested by free_image';
            is $p->{flags},         2, 'force requested by free_image';
        }
    );
};

subtest 'free_image stops before ACL removal and deletion on logout cancellation' => sub {
    my $wrapped = "command ''iscsiadm' '-m' 'node' '--targetname' '$VOL_IQN' "
                . "'--portal' '$PORTAL' '--logout'' failed: received interrupt\n";
    for my $stage (qw(--logout session wait)) {
        my $error = $stage eq '--logout' ? $wrapped : "received interrupt\n";
        with_mocks({
            storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => {}, storageVolumeDelete => {},
        }, {}, sub {
            my ($ua) = @_;
            my $t = PVE::Storage::Custom::QuantaStor::_iscsi();
            $t->{_run_cmd} = sub {
                die $error if $_[-1] eq $stage;
                return "tcp: [1] 10.0.0.1:3260,1 $VOL_IQN\n";
            };
            $t->{_sleep} = sub { die $error } if $stage eq 'wait';
            no warnings 'redefine';
            local *PVE::Storage::Custom::QuantaStor::_iscsi = sub { $t };
            eval { $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0) };
            is $@, $error, "$stage abort propagated";
            ok !$ua->was_called('storageVolumeAclAddRemoveEx'), 'no ACL removal';
            ok !$ua->was_called('storageVolumeDelete'), 'no delete';
        });
    }
};

subtest 'free_image stops deleting on a task abort during ACL removal, cascade or retry' => sub {
    require HTTP::Response;
    my $alarm = "'storage-x'-locked command timed out - aborting";
    my $abort = HTTP::Response->new(500, $alarm, ['Client-Warning' => 'Internal response']);
    # After a failed cascade, the snapshot goes second and the parent retry third.
    for my $case (['ACL', 0], ['cascade', 1], ['retry', 3]) {
        my ($stage, $stop) = @$case;
        my $deletes = 0;
        with_mocks({
            storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN, snapshotIdList => ['snap'] },
            hostGet => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => $stage eq 'ACL' ? $abort : {},
            storageVolumeDelete => sub {
                return $abort if ++$deletes == $stop;
                return { RestError => 'cascade failed [err=493]' } if $deletes == 1;
                return {};
            },
        }, { 'node --logout' => '', session => { _error => 'no sessions' } }, sub {
            eval { $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0) };
            is $@, "$alarm\n", "$stage abort propagates";
            is $deletes, $stop, "no further deletes after $stage abort";
        });
    }
};

subtest 'free_image falls back to per-snapshot delete when cascade fails' => sub {
    # Older QuantaStor builds (observed on 7.0.0.156) fail the cascade delete
    # on a child snapshot (err=493 DELETE_ZVOL_FAILED) after the volume has
    # been exported over iSCSI, yet deleting the same snapshots individually
    # succeeds — so free_image must not give up on the first cascade failure.
    my $delete_calls = 0;
    with_mocks(
        {
            storageVolumeGet => {
                id  => $VOL_UUID,
                iqn => $VOL_IQN,
                snapshotIdList => ['snap-uuid-1', 'snap-uuid-2'],
            },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeDelete         => sub {
                return { RestError => 'WebFault: Failed to delete storage volume [err=493]' }
                    if ++$delete_calls == 1;
                return { status => 'ok' };
            },
        },
        { 'node --logout' => '', 'session' => { _error => 'no sessions' } },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0);
            is $delete_calls, 4, 'cascade attempt + 2 snapshots + volume retry';

            my @del = grep { m{/qstorapi/storageVolumeDelete\?} } @{ $ua->requests_made };
            like $del[1], qr/storageVolumeList=snap-uuid-1/,   'first snapshot deleted individually';
            like $del[2], qr/storageVolumeList=snap-uuid-2/,   'second snapshot deleted individually';
            like $del[3], qr/storageVolumeList=\Q$VOL_UUID\E/, 'volume delete retried after snapshots';
            like $del[3], qr/deleteOptions=4/,                 'retry still requests cascade';
        }
    );
};

subtest 'free_image fallback tolerates snapshots the cascade already deleted' => sub {
    # A failed cascade may have partially completed: children removed, parent
    # refused (seen on 7.0.0.527 — parent zvol briefly busy after target
    # teardown). The per-snapshot pass must skip not-found and still retry
    # the parent instead of dying on the already-deleted snapshot.
    my $delete_calls = 0;
    with_mocks(
        {
            storageVolumeGet => {
                id  => $VOL_UUID,
                iqn => $VOL_IQN,
                snapshotIdList => ['snap-uuid-1'],
            },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeDelete         => sub {
                my ($params) = @_;
                $delete_calls++;
                return { RestError => 'WebFault: Failed to delete storage volume [err=493]' }
                    if $delete_calls == 1;
                return { RestError => 'WebFault: Specified StorageVolume object snap-uuid-1 could not be found. [err=5]' }
                    if $params->{storageVolumeList} eq 'snap-uuid-1';
                return { status => 'ok' };
            },
        },
        { 'node --logout' => '', 'session' => { _error => 'no sessions' } },
        sub {
            my ($ua) = @_;
            my $ret = eval { $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0); 1 };
            ok $ret, 'free_image succeeds despite already-gone snapshot' or diag $@;
            is $delete_calls, 3, 'cascade + not-found snapshot + parent retry';
        }
    );
};

subtest 'free_image rethrows cascade failure when volume has no snapshots' => sub {
    # A cascade failure on a snapshotless volume is a different problem —
    # falling back would just repeat the same doomed delete, so propagate it.
    my $calls = 0;
    with_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeDelete         => sub {
                return { RestError => 'Dataset is busy [err=493]' } if ++$calls == 1;
                return {};
            },
        },
        { 'node --logout' => '', 'session' => { _error => 'no sessions' } },
        sub {
            eval { $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0) };
            like $@, qr/err=493/, 'original delete error propagated';
            is $calls, 1, 'no retry attempted without snapshots';
        }
    );
};

subtest 'free_image is a no-op when volume already gone (idempotent)' => sub {
    # PVE retries deletes on some paths; raising "not found" creates a stuck
    # state. Treat already-gone as success.
    with_mocks(
        {
            storageVolumeGet    => { RestError =>
                'Specified StorageVolume object vm-100-disk-0 could not be found. [err=5]' },
        },
        {},
        sub {
            my ($ua, $runner) = @_;
            my $rv = eval { $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0) };
            is $@, '',     'no error raised';
            is $rv, undef, 'returns undef';
            ok !$ua->was_called('storageVolumeDelete'), 'no delete call attempted';
        }
    );
};

subtest 'volume_snapshot_delete is a no-op when snapshot already gone' => sub {
    with_mocks(
        {
            storageVolumeGet => { RestError =>
                'Specified StorageVolume object vm-100-disk-0_snap1 could not be found. [err=5]' },
        },
        {},
        sub {
            my ($ua) = @_;
            my $rv = eval { $CLASS->volume_snapshot_delete(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1') };
            is $@, '',     'no error raised';
            is $rv, undef, 'returns undef';
            ok !$ua->was_called('storageVolumeDelete'), 'no delete call attempted';
        }
    );
};

subtest 'free_image still deletes volume when ACL remove fails' => sub {
    # Simulates an already-detached volume: host lookup succeeds but
    # ACL remove returns a RestError. Delete must still happen.
    with_mocks(
        {
            storageVolumeGet        => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet                 => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { RestError => 'ACL entry not found' },
            storageVolumeDelete     => { status => 'ok' },
        },
        { 'node --logout' => '', 'session' => { _error => 'no sessions' } },
        sub {
            my ($ua, $runner) = @_;
            # Suppress the expected warning so test output stays clean.
            my $warn; local $SIG{__WARN__} = sub { $warn = $_[0] };

            eval { $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0) };
            is $@, '', 'free_image did not die';
            ok $ua->was_called('storageVolumeDelete'), 'volume deleted despite ACL failure';
            like $warn, qr/teardown warning/, 'warned about teardown failure';
        }
    );
};

subtest 'free_image dies when volume_delete itself fails' => sub {
    with_mocks(
        {
            storageVolumeGet        => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet                 => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeDelete     => { RestError => 'Volume is busy' },
        },
        { 'node --logout' => '', 'session' => { _error => 'no sessions' } },
        sub {
            my ($ua, $runner) = @_;
            eval { $CLASS->free_image('qs1', make_scfg(), 'vm-100-disk-0', 0) };
            like $@, qr/Volume is busy/, 'delete failure surfaces to caller';
        }
    );
};

# ---------------------------------------------------------------------------
# 9. activate_volume / deactivate_volume
# ---------------------------------------------------------------------------

subtest 'activate_volume grants ACL only if needed, then logs in' => sub {
    my $host = { id => $HOST_UUID };
    for my $case (
        ['local ACL',        $host, [{ hostId => 'other' }, { hostId => $HOST_UUID }], 0],
        ['other host only',  $host, [{ hostId => 'other' }], 1],
        ['other volume',     $host, [{ hostId => $HOST_UUID, storageVolumeId => 'other-vol' }], 1],
        ['no ACLs',          $host, [], 1],
        ['enum failed',      $host, { RestError => 'access denied' }, 1],
        ['host lookup failed', { RestError => 'access denied' }, [{ hostId => $HOST_UUID }], 1],
    ) {
        my ($label, $lookup, $rows, $add) = @$case;
        with_mocks({
            storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet                     => sub { $_[0]{host} eq $LOCAL_IQN ? $lookup : undef },
            storageVolumeAclEnum        => $rows,
            storageVolumeAclAddRemoveEx => { status => 'ok' },
        }, { 'discovery' => '', 'node --login' => '' }, sub {
            my ($ua, $runner) = @_;
            $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {});
            is_deeply $ua->params_for('storageVolumeAclAddRemoveEx'),
                $add ? { storageVolumeList => $VOL_UUID, host => $LOCAL_IQN, modType => 0 } : undef,
                "$label: only grant access if not already confirmed";
            ok $runner->was_called('node --login'), "$label: iSCSI login called";
        });
    }
};

# The skip trusts QuantaStor's ACL list. If the target turns this node away,
# activation re-sends the add once (as every activation did before the skip),
# but not for transport failures, and at most once per volume per cooldown.
my %ACL_LISTED = (
    storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
    hostGet                     => { id => $HOST_UUID },
    storageVolumeAclEnum        => [{ hostId => $HOST_UUID }],
    storageVolumeAclAddRemoveEx => { status => 'ok' },
);
# How PVE::Tools::run_command reports an iscsiadm failure (stderr is not kept).
sub login_exit { return { _error => "command 'iscsiadm -m node --login' failed: exit code $_[0]" } }
sub login_count { my ($runner) = @_; return scalar grep { $_->{sig} eq 'node --login' } @{ $runner->calls_made } }
sub acl_adds    { my ($ua) = @_; return scalar $ua->was_called('storageVolumeAclAddRemoveEx') }
# Every test starts with no repair stamps unless it says otherwise.
$PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);

for my $case ([24, 'authorization failure'], [21, 'no such target'], [19, 'fatal login']) {
    my ($code, $why) = @$case;
    subtest "activate_volume re-adds a listed ACL once on iscsiadm exit $code ($why)" => sub {
        local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
        with_mocks(\%ACL_LISTED, { 'discovery' => '', 'node --login' => [login_exit($code), ''] }, sub {
            my ($ua, $runner) = @_;
            ok $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}), 'activation recovered';
            is acl_adds($ua), 1, 'ACL re-sent exactly once';
            is_deeply $ua->params_for('storageVolumeAclAddRemoveEx'),
                { storageVolumeList => $VOL_UUID, host => $LOCAL_IQN, modType => 0 }, 'an add for this node';
            is login_count($runner), 2, 'login retried once';
        });
    };
}

for my $case ([8, 'transport timeout'], [4, 'connect problem'], [20, 'iscsid not running'], [5, 'generic login failure']) {
    my ($code, $why) = @$case;
    subtest "activate_volume does not touch a listed ACL on iscsiadm exit $code ($why)" => sub {
        local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
        with_mocks(\%ACL_LISTED, { 'discovery' => '', 'node --login' => login_exit($code) }, sub {
            my ($ua, $runner) = @_;
            eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
            like $@, qr/exit code $code\b/, 'transport failure surfaces unchanged';
            is acl_adds($ua), 0, 'no ACL re-add: it would pause the whole target and cannot help';
            is login_count($runner), 1, 'no retry';
        });
    };
}

# Exit 21 ("no node record") also follows a discovery that never reached the
# portal, e.g. a node with no record for a volume during a network outage.
subtest 'activate_volume does not touch a listed ACL when the portal is unreachable' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    with_mocks(\%ACL_LISTED, { 'discovery' => { _error => 'exit code 4' }, 'node --login' => login_exit(21) }, sub {
        my ($ua, $runner) = @_;
        no warnings 'redefine';
        local *PVE::Storage::QuantaStor::ISCSIManager::portal_reachable = sub { 0 };
        eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
        like $@, qr/exit code 21/, 'failure surfaces unchanged';
        is acl_adds($ua), 0, 'no ACL re-add while the portal does not answer';
        is login_count($runner), 1, 'no retry';
    });
};

# Logged in but no LUN: the session already exists, so login() returns early
# unless the repair logs out first. A runner that tracks session state makes
# the logout load-bearing (without it the retry finds the session and fails).
subtest 'activate_volume re-adds a listed ACL when the device never appears' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    my $ua = Test::QuantaStor::MockUA->new(responses => \%ACL_LISTED);
    my ($in_session, $lun, @ops) = (1, 0);
    my $run = sub {
        my $cmd = "@_";
        if ($cmd =~ /-m session/) { return $in_session ? "tcp: [1] $PORTAL:3260,1 $VOL_IQN (non-flash)\n" : '' }
        if ($cmd =~ /--logout/)   { push @ops, 'logout'; $in_session = 0; return '' }
        if ($cmd =~ /--login/)    { push @ops, 'login';  $in_session = 1; $lun = acl_adds($ua); return '' }
        return '';
    };
    no warnings 'redefine';
    local *PVE::Storage::Custom::QuantaStor::_client = sub {
        PVE::Storage::QuantaStor::APIClient->new(host => $API_HOST, username => 'admin', password => 'x',
            _ua => $ua, _sleep => sub { });
    };
    local *PVE::Storage::Custom::QuantaStor::_iscsi = sub {
        PVE::Storage::QuantaStor::ISCSIManager->new(
            _sysfs_root => "$Bin/no-sysfs",
            portal => $PORTAL, _run_cmd => $run, _initiator_file => _temp_initiator_file(),
            # The LUN shows up only on a login made after the target config is pushed again.
            _path_exists => sub { $lun }, _sleep => sub { }, _portal_reachable => sub { 1 });
    };
    ok $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}), 'device appeared after the re-add';
    is acl_adds($ua), 1, 'ACL re-sent exactly once';
    is_deeply \@ops, ['logout', 'login'], 'stale session logged out, then a fresh login';
};

subtest 'activate_volume gives up after one re-add' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    with_mocks(\%ACL_LISTED, { 'discovery' => '', 'node --login' => login_exit(24) }, sub {
        my ($ua, $runner) = @_;
        eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
        like $@, qr/exit code 24/, 'second failure surfaces';
        is acl_adds($ua), 1, 'one re-add, no loop';
        is login_count($runner), 2, 'one retry';
    });
};

subtest 'activate_volume re-adds a volume\'s ACL at most once per cooldown' => sub {
    my $dir = tempdir(CLEANUP => 1);
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = $dir;
    with_mocks(\%ACL_LISTED, { 'discovery' => '', 'node --login' => login_exit(24) }, sub {
        my ($ua, $runner) = @_;
        eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) } for 1 .. 3;
        like $@, qr/exit code 24/, 'still fails';
        is acl_adds($ua), 1, 'three failed starts, one re-add';
        is login_count($runner), 4, 'retry only on the first (2 + 1 + 1 logins)';
        ok -e "$dir/acl-repair-$VOL_UUID", 'cooldown stamp written for the volume';

        # The storage window has passed but the volume's own cooldown has not.
        my $past = time() - $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STORAGE_SECS - 1;
        utime $past, $past, "$dir/acl-repair-storage-qs1";
        eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
        is acl_adds($ua), 1, 'volume cooldown alone blocks a second repair of the same volume';

        # Past the window the repair is allowed again.
        my $old = time() - $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_COOLDOWN_SECS - 1;
        utime $old, $old, "$dir/acl-repair-$VOL_UUID", "$dir/acl-repair-storage-qs1";
        eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
        is acl_adds($ua), 2, 'repair allowed again after the cooldown';
    });
};

# A fault that refuses every volume (target config lost, CHAP, restart storm)
# must not pause the target once per volume: one repair per storage per window.
subtest 'activate_volume repairs one volume per storage per window' => sub {
    my $dir = tempdir(CLEANUP => 1);
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = $dir;
    my %vols = ('vm-100-disk-0' => 'vol-a', 'vm-100-disk-1' => 'vol-b');
    with_mocks({ %ACL_LISTED,
        storageVolumeGet     => sub { { id => $vols{ $_[0]{storageVolume} }, iqn => "$VOL_IQN-$vols{ $_[0]{storageVolume} }" } },
        storageVolumeAclEnum => sub { [{ hostId => $HOST_UUID, storageVolumeId => $_[0]{storageVolume} }] },
    }, { 'discovery' => '', 'node --login' => login_exit(24) }, sub {
        my ($ua, $runner) = @_;
        eval { $CLASS->activate_volume('qs1', make_scfg(), $_, undef, {}) } for sort keys %vols;
        is acl_adds($ua), 1, 'two refused volumes, one repair';
        ok -e "$dir/acl-repair-vol-a",  'first volume repaired';
        ok !-e "$dir/acl-repair-vol-b", 'second volume not marked: it was not repaired';

        my $old = time() - $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STORAGE_SECS - 1;
        utime $old, $old, "$dir/acl-repair-storage-qs1";
        eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-1', undef, {}) };
        is acl_adds($ua), 2, 'second volume repaired once the storage window passed';
    });
};

subtest 'activate_volume treats a repair stamp from the future as expired' => sub {
    my $dir = tempdir(CLEANUP => 1);
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = $dir;
    my $future = time() + 3600;   # clock stepped back since the stamp was written
    for my $f ("$dir/acl-repair-$VOL_UUID", "$dir/acl-repair-storage-qs1") {
        open my $fh, '>', $f or die $!; close $fh; utime $future, $future, $f;
    }
    with_mocks(\%ACL_LISTED, { 'discovery' => '', 'node --login' => [login_exit(24), ''] }, sub {
        my ($ua) = @_;
        ok $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}), 'repaired';
        is acl_adds($ua), 1, 'future stamps did not block the repair';
    });
};

subtest 'activate_volume reports both errors when the re-add fails' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    with_mocks({ %ACL_LISTED, storageVolumeAclAddRemoveEx => { RestError => 'Failed to update ACL [err=7]' } },
        { 'discovery' => '', 'node --login' => login_exit(24) }, sub {
        eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
        like $@, qr/exit code 24.*ACL re-add also failed.*err=7/s, 'attach error and re-add error both reported';
    });
};

subtest 'activate_volume does not probe the portal for exit 19 or 24' => sub {
    for my $code (19, 24) {
        local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
        with_mocks(\%ACL_LISTED, { 'discovery' => '', 'node --login' => [login_exit($code), ''] }, sub {
            my ($ua) = @_;
            no warnings 'redefine';
            # e.g. multipath: the configured portal is down, the data portals refuse.
            local *PVE::Storage::QuantaStor::ISCSIManager::portal_reachable = sub { 0 };
            ok $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}), "exit $code: repaired";
            is acl_adds($ua), 1, "exit $code: the target answered, so no probe gate";
        });
    }
};

subtest '_access_failure classifies attach errors' => sub {
    my $af = \&PVE::Storage::Custom::QuantaStor::_access_failure;
    my ($iscsi, $fc) = (make_scfg(), make_fc_scfg());
    for my $case (
        ["command 'iscsiadm -m node --login' failed: exit code 24", 'refused'],
        ["command 'iscsiadm -m node --login' failed: exit code 19", 'refused'],
        ["command 'iscsiadm -m node --login' failed: exit code 21", 'no-record'],
        ["Command failed (rc=24): iscsiadm -m node --login\nOutput: ", 'refused'],
        ["Command failed (rc=21): iscsiadm -m node --login\nOutput: ", 'no-record'],
        ["login_all: all logins failed: 10.0.0.1:3260: exit code 8; 10.0.0.2:3260: exit code 24", 'refused'],
        ["login_all: all logins failed: 10.0.0.1:3260: exit code 21; 10.0.0.2:3260: exit code 8", 'no-record'],
        ["command 'iscsiadm -m node --login' failed: exit code 8", ''],
        ["command 'iscsiadm -m node --login' failed: exit code 2", ''],
        ["command 'iscsiadm -m node --login' failed: exit code 190", ''],
        ["login failed for 'iqn.2009-10.com.osnexus:pool:vm-rc=21-disk-0': timeout", ''],
        ["QuantaStor activate_volume: iSCSI device '/dev/x' did not appear after 30s", 'refused'],
    ) {
        is $af->($iscsi, $case->[0]), $case->[1], "iSCSI: '$case->[0]' -> '$case->[1]'";
    }
    is $af->($fc, "command 'multipath -a 3620' failed: exit code 24"), '', 'FC: exit codes are not iscsiadm codes';
    is $af->($fc, "QuantaStor: FC multipath map for 'x' (3620) did not appear after 30s"), 'refused', 'FC: map never appeared';
};

subtest 'activate_volume still repairs when the cooldown stamp cannot be written' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = '/nonexistent/dir/for/stamps';
    with_mocks(\%ACL_LISTED, { 'discovery' => '', 'node --login' => [login_exit(24), ''] }, sub {
        my ($ua, $runner) = @_;
        ok $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}), 'activation recovered';
        is acl_adds($ua), 1, 'repair ran without a stamp';
    });
};

subtest 'activate_volume does not retry a login failure after a real add' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    with_mocks({ %ACL_LISTED, storageVolumeAclEnum => [] }, { 'discovery' => '', 'node --login' => login_exit(24) }, sub {
        my ($ua, $runner) = @_;
        eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
        like $@, qr/exit code 24/, 'failure surfaces as before';
        is acl_adds($ua), 1, 'only the original add';
        is login_count($runner), 1, 'no retry: the add already pushed the target config';
    });
};

subtest 'activate_volume does not touch a listed ACL when the first attach works' => sub {
    with_mocks(\%ACL_LISTED, { 'discovery' => '', 'node --login' => '' }, sub {
        my ($ua, $runner) = @_;
        $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {});
        is acl_adds($ua), 0, 'no ACL change on the happy path';
        is login_count($runner), 1, 'single login';
    });
};

subtest 'multipath: activate_volume re-adds a listed ACL when the map never appears' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    my $scfg = make_scfg(); $scfg->{multipath} = 1;
    my $map_tries = 0;
    with_mocks({ %ACL_LISTED, storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN, deviceDescriptor => '0123456789abcdef01234567' } },
        { 'discovery' => '', 'node --login' => '' },
        sub {
            my ($ua, $runner) = @_;
            no warnings 'redefine';
            local *PVE::Storage::QuantaStor::ISCSIManager::add_map = sub { ++$map_tries; return acl_adds($ua) };
            ok $CLASS->activate_volume('qs1', $scfg, 'vm-100-disk-0', undef, {}), 'map built after the re-add';
            is $map_tries, 2, 'map retried once';
            is acl_adds($ua), 1, 'ACL re-sent exactly once';
        });
};

# A freshly cloned volume can exist before SCST has created its iSCSI target, so
# the ACL add comes back 5xx ("interrupted by signal") and the clone dies. The
# add is idempotent, so it is retried; non-5xx must still fail fast.
subtest 'activate_volume retries ACL add through a transient 5xx' => sub {
    my $calls = 0;
    with_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeAclAddRemoveEx => sub {
                return { _http_error => '500 Internal Server Error' } if ++$calls == 1;
                return { status => 'ok' };
            },
        },
        { 'discovery' => '', 'node --login' => '' },
        sub {
            my ($ua, $runner) = @_;
            local $PVE::Storage::Custom::QuantaStor::ACL_ADD_RETRY_SECS = 0;
            $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {});
            is $calls, 2, 'retried once after the transient 5xx';
            ok $runner->was_called('node --login'), 'login proceeded after the retry';
        }
    );
};

subtest 'activate_volume does not retry a non-5xx ACL failure' => sub {
    my $calls = 0;
    with_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeAclAddRemoveEx => sub {
                $calls++;
                return { RestError => 'Authentication check failed [err=26]' };
            },
        },
        { 'discovery' => '', 'node --login' => '' },
        sub {
            my ($ua, $runner) = @_;
            local $PVE::Storage::Custom::QuantaStor::ACL_ADD_RETRY_SECS = 0;
            eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
            like $@, qr/Authentication check failed/, 'auth error surfaces as-is';
            is $calls, 1, 'failed fast — no retry burned on a non-transient error';
            ok !$runner->was_called('node --login'), 'did not attempt login';
        }
    );
};

subtest 'ACL add retries only unsent transient transport failures' => sub {
    require HTTP::Response;
    for my $case (
        ["Can't connect to qs:8153 (Connection refused)", 5],
        ["Can't connect to qs:8153 (Connection reset by peer)", 5],
        ["Can't connect to qs:8153 (certificate verify failed)", 1],
        ["Can't connect to qs:8153 (OCSP: certificate revoked)", 1],
        ['Status read failed: Connection timed out', 1],
        ['read failed: Connection reset by peer', 1],
        ['Status read failed: Connection reset by peer', 1],
        ['Header read failed: Connection reset by peer', 1],
        ['read timeout', 1],
    ) {
        my ($reason, $expected) = @$case;
        my $calls = 0;
        with_mocks({
            storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeAclAddRemoveEx => sub {
                $calls++;
                return HTTP::Response->new(500, $reason, ['Client-Warning' => 'Internal response']);
            },
        }, {}, sub {
            local $PVE::Storage::Custom::QuantaStor::ACL_ADD_RETRY_SECS = 0;
            eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0') };
            like $@, qr/\Q$reason\E/, 'transport failure propagates';
            is $calls, $expected, $reason;
        });
    }

    my $now = 0;
    my @timeouts;
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'qs', username => 'u', password => 'p', timeout => 8,
        _time => sub { $now }, _sleep => sub { $now += $_[0] },
    );
    no warnings qw(once redefine);
    local $PVE::Storage::Custom::QuantaStor::ACL_ADD_RETRY_SECS = 1;
    $client->_ua->timeout(0);
    local *LWP::UserAgent::get = sub {
        push @timeouts, $_[0]->timeout;
        $now += @timeouts == 1 ? 2 : 5;
        return HTTP::Response->new(500, "Can't connect to qs:8153 (No route to host)",
            ['Client-Warning' => 'Internal response']);
    };
    eval { PVE::Storage::Custom::QuantaStor::_acl_add($client, {}, 'qs1', $VOL_UUID, $LOCAL_IQN, 'add', 1) };
    like $@, qr/No route to host/, 'last connection failure propagates';
    is_deeply \@timeouts, [8, 5], 'ACL attempts and backoff share one deadline';
    is $now, 8, 'no backoff after expiry';
    is $client->_ua->timeout, 0, 'original UA timeout restored';

    # A retryable status can arrive just before cancellation during decoding.
    my $adds = 0;
    local *LWP::UserAgent::get = sub {
        $adds++;
        return HTTP::Response->new(503, 'Unavailable', [], '{}');
    };
    local *PVE::Storage::QuantaStor::APIClient::_decode_bounded = sub { die "received interrupt\n" };
    eval { PVE::Storage::Custom::QuantaStor::_acl_add($client, {}, 'qs1', $VOL_UUID, $LOCAL_IQN, 'add', 1) };
    is $@, "received interrupt\n", 'ACL add propagates cancellation';
    is $adds, 1, 'no further ACL writes after cancellation';
};

subtest 'activate_volume gives up after the retry budget' => sub {
    my $calls = 0;
    with_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeAclAddRemoveEx => sub {
                $calls++;
                return { _http_error => '500 Internal Server Error' };
            },
        },
        { 'discovery' => '', 'node --login' => '' },
        sub {
            no warnings 'once';   # fully-qualified knob referenced once here
            local $PVE::Storage::Custom::QuantaStor::ACL_ADD_RETRY_SECS = 0;
            local $PVE::Storage::Custom::QuantaStor::ACL_ADD_ATTEMPTS   = 3;
            eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
            like $@, qr/HTTP 500/, 'surfaces the final error';
            is $calls, 3, 'stopped at the configured attempt budget';
        }
    );
};

subtest 'activate_volume on a snapshot activates the snapshot volume' => sub {
    with_mocks(
        {
            storageVolumeGet            => { id => 'snap-vol-uuid', iqn => "$VOL_IQN-snap" },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
        },
        { 'discovery' => '', 'node --login' => '' },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', 'vzdump', {});
            is $ua->params_for('storageVolumeGet')->{storageVolume},
                'vm-100-disk-0_vzdump', 'activated the snapshot volume';
            ok $runner->was_called('node --login'), 'iSCSI login called';
        }
    );
};

subtest 'activate_volume dies when device symlink never appears' => sub {
    my $ua     = Test::QuantaStor::MockUA->new(responses => {
        storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
        storageVolumeAclAddRemoveEx => { status => 'ok' },
    });
    my $runner = Test::QuantaStor::MockCmdRunner->new(responses => {
        'discovery' => '', 'node --login' => '',
    });

    no warnings 'redefine';
    local *PVE::Storage::Custom::QuantaStor::_client = sub {
        return PVE::Storage::QuantaStor::APIClient->new(
            host => $API_HOST, username => 'admin', password => 'x',
            _ua => $ua,
            # Stub sleep so wait_for_session_gone polls don't pay real cost.
            _sleep => sub { },
        );
    };
    local *PVE::Storage::Custom::QuantaStor::_iscsi = sub {
        return PVE::Storage::QuantaStor::ISCSIManager->new(
            portal          => $PORTAL,
            _sysfs_root     => "$Bin/no-sysfs",
            _run_cmd        => $runner->as_coderef,
            _initiator_file => _temp_initiator_file(),
            _path_exists    => sub { 0 },   # symlink never appears
            _sleep          => sub { },     # don't actually sleep in test
        );
    };

    eval { $CLASS->activate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {}) };
    like $@, qr/iSCSI device .* did not appear/, 'dies with clear message on timeout';
};

subtest 'deactivate_volume logs out and removes ACL' => sub {
    with_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
        },
        { 'node --logout' => '', 'session' => { _error => 'no sessions' } },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->deactivate_volume('qs1', make_scfg(), 'vm-100-disk-0', undef, {});
            ok $runner->was_called('node --logout'), 'iSCSI logout called';
            ok $ua->was_called('storageVolumeAclAddRemoveEx'), 'ACL removed';
            my $p = $ua->params_for('storageVolumeAclAddRemoveEx');
            is $p->{modType}, 1, 'modType=1 (remove)';
        }
    );
};

subtest 'deactivate_volume keeps the ACL when keep_acl is set' => sub {
    with_mocks({
        storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
        hostGet                     => { id => $HOST_UUID },
        storageVolumeAclAddRemoveEx => { status => 'ok' },
    }, { 'node --logout' => '', 'session' => { _error => 'no sessions' } }, sub {
        my ($ua, $runner) = @_;
        $CLASS->deactivate_volume('qs1', { %{make_scfg()}, keep_acl => 1 }, 'vm-100-disk-0', undef, {});
        ok $runner->was_called('node --logout'), 'iSCSI logout called';
        ok !$ua->was_called('storageVolumeAclAddRemoveEx'), 'ACL retained';
    });
};

# ---------------------------------------------------------------------------
# 9b. volume_resize
# ---------------------------------------------------------------------------

subtest 'volume_resize refuses to resize a snapshot' => sub {
    with_mocks(
        { storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN } },
        {},
        sub {
            my ($ua) = @_;
            eval { $CLASS->volume_resize(make_scfg(), 'qs1', 'vm-100-disk-0', 1024, 0, 'snap1') };
            like $@, qr/resizing a snapshot is not supported/, 'dies';
            ok !$ua->was_called('storageVolumeResize'), 'nothing resized';
        }
    );
};

subtest 'volume_resize online (running VM): force flag + rescan, no logout' => sub {
    # Online resize: keep QEMU's fd valid by NOT logging out. Pass flags=2 to
    # bypass QS's active-session rejection (err=76). Rescan so the kernel
    # picks up the new LUN geometry before PVE's QMP block_resize fires.
    with_mocks(
        {
            storageVolumeGet    => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeResize => { task => { id => 'task-1' } },
        },
        {
            # session lookup for rescan's is_logged_in check
            'session'       => "tcp: [1] $PORTAL:3260,1 $VOL_IQN (non-flash)\n",
            'node --rescan' => '',
        },
        sub {
            my ($ua, $runner) = @_;

            my $new_size = 6 * 1024 * 1024 * 1024;   # 6 GiB
            my $rv = $CLASS->volume_resize(make_scfg(), 'qs1', 'vm-100-disk-0',
                                           $new_size, 1);
            is $rv, $new_size, 'returns the new size';

            ok  $ua->was_called('storageVolumeResize'),    'storageVolumeResize called';
            my $p = $ua->params_for('storageVolumeResize');
            is $p->{flags}, 2, 'flags=2 (force) passed to QS — bypasses err=76';
            is $p->{newSizeInBytes}, $new_size, 'new size passed through';

            ok  $runner->was_called('node --rescan'), 'iscsiadm --rescan called';
            ok !$runner->was_called('node --logout'), 'NO iscsi logout (would destroy QEMU fd)';
            ok !$runner->was_called('node --login'),  'NO iscsi login (already connected)';
        }
    );
};

subtest 'volume_resize stopped VM with lingering session: rescan still issued' => sub {
    # PVE doesn't always call deactivate_volume on stop for shared iSCSI, so
    # the session is typically still alive when volume_resize fires for a
    # stopped VM. Rescan must still run so the kernel's cached LUN geometry
    # gets refreshed — otherwise the next VM start sees stale size.
    with_mocks(
        {
            storageVolumeGet    => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeResize => { task => { id => 'task-2' } },
        },
        {
            # Session is alive even though VM is "stopped"
            'session'       => "tcp: [1] $PORTAL:3260,1 $VOL_IQN (non-flash)\n",
            'node --rescan' => '',
        },
        sub {
            my ($ua, $runner) = @_;

            my $new_size = 6 * 1024 * 1024 * 1024;
            my $rv = $CLASS->volume_resize(make_scfg(), 'qs1', 'vm-100-disk-0',
                                           $new_size, 0);
            is $rv, $new_size, 'returns the new size';

            my $p = $ua->params_for('storageVolumeResize');
            is $p->{flags}, 2, 'flags=2 (force) — uniform with running path';

            ok  $runner->was_called('node --rescan'), 'rescan issued unconditionally';
            ok !$runner->was_called('node --logout'), 'no logout';
        }
    );
};

subtest 'volume_resize without active session: rescan is a no-op' => sub {
    # Edge case: VM stopped AND iSCSI session already torn down. rescan should
    # not try to issue iscsiadm --rescan in that state (ISCSIManager::rescan
    # short-circuits when is_logged_in returns false).
    with_mocks(
        {
            storageVolumeGet    => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeResize => { task => { id => 'task-3' } },
        },
        {
            'session' => { _error => 'iscsiadm: No active sessions.' },
        },
        sub {
            my ($ua, $runner) = @_;
            my $new_size = 6 * 1024 * 1024 * 1024;
            $CLASS->volume_resize(make_scfg(), 'qs1', 'vm-100-disk-0', $new_size, 0);

            ok  $ua->was_called('storageVolumeResize'),  'resize still happens';
            ok !$runner->was_called('node --rescan'),    'rescan command suppressed (no session)';
        }
    );
};

# ---------------------------------------------------------------------------
# 10. Snapshot hooks
# ---------------------------------------------------------------------------

subtest 'volume_snapshot creates snap with correct name' => sub {
    with_mocks(
        { storageVolumeSnapshot => { id => 'snap-uuid' } },
        {},
        sub {
            my ($ua) = @_;
            $CLASS->volume_snapshot(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1');
            my $p = $ua->params_for('storageVolumeSnapshot');
            is $p->{storageVolume}, 'vm-100-disk-0',        'source volume';
            is $p->{snapshotName},  'vm-100-disk-0_snap1',  'snap name uses _ separator';
        }
    );
};

subtest 'volume_snapshot_delete removes snap volume' => sub {
    with_mocks(
        {
            storageVolumeGet    => { id => 'snap-vol-uuid' },
            storageVolumeDelete => { status => 'ok' },
        },
        {},
        sub {
            my ($ua) = @_;
            $CLASS->volume_snapshot_delete(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1', 0);
            my $get_p = $ua->params_for('storageVolumeGet');
            is $get_p->{storageVolume}, 'vm-100-disk-0_snap1', 'fetched correct snap volume';
            ok $ua->was_called('storageVolumeDelete'), 'delete called';
        }
    );
};

subtest 'volume_snapshot_delete deactivates a snapshot this node has mounted' => sub {
    my @deact;
    no warnings 'redefine';
    local *PVE::Storage::Custom::QuantaStor::deactivate_volume = sub { shift; push @deact, [@_] };
    with_mocks(
        {
            storageVolumeGet    => { id => 'snap-vol-uuid', iqn => "$VOL_IQN-snap" },
            storageVolumeDelete => { status => 'ok' },
        },
        { 'session' => "tcp: [1] $PORTAL:3260,1 $VOL_IQN-snap (non-flash)\n" },
        sub {
            my ($ua) = @_;
            $CLASS->volume_snapshot_delete(make_scfg(), 'qs1', 'vm-100-disk-0', 'vzdump', 0);
            is scalar(@deact), 1, 'deactivated before delete';
            is $deact[0][3], 'vzdump', 'deactivated the snapshot, not the volume';
            ok $ua->was_called('storageVolumeDelete'), 'delete called';
        }
    );
};

subtest 'volume_snapshot_delete retries a busy (err=493) delete until it succeeds' => sub {
    # Appliances without the server-side fix refuse to destroy a fresh snapshot
    # zvol for a few minutes. A single hard failure leaves the guest locked
    # (snapshot-delete), so the hook must ride out the window.
    my $calls = 0;
    with_mocks(
        {
            storageVolumeGet    => { id => 'snap-vol-uuid' },
            storageVolumeDelete => sub {
                return { RestError => 'WebFault: Failed to delete storage volume vm-100-disk-0_snap1. Dataset is busy [err=493]' }
                    if ++$calls < 3;
                return { status => 'ok' };
            },
        },
        {},
        sub {
            local $PVE::Storage::Custom::QuantaStor::SNAP_DELETE_RETRY_SECS = 0;
            my $rv = eval { $CLASS->volume_snapshot_delete(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1', 0); 1 };
            ok $rv, 'delete succeeded after retries' or diag $@;
            is $calls, 3, 'two busy refusals then success';
        }
    );
};

subtest 'volume_snapshot_delete treats snapshot vanishing mid-retry as success' => sub {
    # The appliance's own deferred retry can finish the delete between our
    # attempts; a not-found on retry means the goal was reached.
    my $calls = 0;
    with_mocks(
        {
            storageVolumeGet    => { id => 'snap-vol-uuid' },
            storageVolumeDelete => sub {
                return { RestError => 'WebFault: Failed to delete storage volume [err=493]' } if ++$calls == 1;
                return { RestError => 'Specified StorageVolume object snap-vol-uuid could not be found. [err=5]' };
            },
        },
        {},
        sub {
            local $PVE::Storage::Custom::QuantaStor::SNAP_DELETE_RETRY_SECS = 0;
            my $rv = eval { $CLASS->volume_snapshot_delete(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1', 0); 1 };
            ok $rv, 'not-found on retry is success' or diag $@;
            is $calls, 2, 'stopped retrying once the snapshot was gone';
        }
    );
};

subtest 'volume_snapshot_delete gives up after the retry budget' => sub {
    my $calls = 0;
    with_mocks(
        {
            storageVolumeGet    => { id => 'snap-vol-uuid' },
            storageVolumeDelete => sub {
                $calls++;
                return { RestError => 'WebFault: Failed to delete storage volume [err=493]' };
            },
        },
        {},
        sub {
            local $PVE::Storage::Custom::QuantaStor::SNAP_DELETE_RETRY_SECS = 0;
            local $PVE::Storage::Custom::QuantaStor::SNAP_DELETE_ATTEMPTS   = 4;
            eval { $CLASS->volume_snapshot_delete(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1', 0) };
            like $@, qr/err=493/, 'busy error surfaces once the budget is spent';
            is $calls, 4, 'exactly SNAP_DELETE_ATTEMPTS attempts made';
        }
    );
};

subtest 'volume_snapshot_delete does not retry a non-busy failure' => sub {
    my $calls = 0;
    with_mocks(
        {
            storageVolumeGet    => { id => 'snap-vol-uuid' },
            storageVolumeDelete => sub {
                $calls++;
                return { RestError => 'Authentication check failed [err=26]' };
            },
        },
        {},
        sub {
            local $PVE::Storage::Custom::QuantaStor::SNAP_DELETE_RETRY_SECS = 0;
            eval { $CLASS->volume_snapshot_delete(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1', 0) };
            like $@, qr/Authentication check failed/, 'auth error surfaces as-is';
            is $calls, 1, 'failed fast on a non-transient error';
        }
    );
};

subtest 'volume_snapshot_rollback: logout then rollback when session active, no re-login' => sub {
    with_mocks(
        {
            storageVolumeGet      => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeRollback => { id => $VOL_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            hostGet => { id => $HOST_UUID },
            sessionEnum           => [],   # QS confirms no sessions
        },
        {
            # First call (is_logged_in check): session active.
            # Second call (wait_for_logout poll): gone.
            'session'       => [
                "tcp: [1] $PORTAL:3260,1 $VOL_IQN (non-flash)\n",
                { _error => 'no sessions' },
            ],
            'node --logout' => '',
        },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->volume_snapshot_rollback(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1');
            ok $runner->was_called('node --logout'),      'logged out before rollback';
            ok $ua->was_called('storageVolumeRollback'),  'rollback API called';
            ok !$runner->was_called('node --login'),      'no re-login (PVE calls activate_volume on next start)';

            my $rb_p = $ua->params_for('storageVolumeRollback');
            is $rb_p->{snapshotVolume}, 'vm-100-disk-0_snap1', 'correct snap name';
        }
    );
};

subtest 'volume_snapshot_rollback: skips iSCSI ops when volume not active' => sub {
    with_mocks(
        {
            storageVolumeGet      => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeRollback => { id => $VOL_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            hostGet => { id => $HOST_UUID },
            sessionEnum           => [],
        },
        {
            'session' => { _error => 'no sessions' },
        },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->volume_snapshot_rollback(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1');
            ok  $ua->was_called('storageVolumeRollback'),  'rollback API called';
            ok !$runner->was_called('node --logout'),      'no logout for inactive volume';
            ok !$runner->was_called('node --login'),       'no login for inactive volume';
        }
    );
};

subtest 'volume_snapshot_rollback waits for QS-side session GC before calling rollback' => sub {
    # Bug seen in live testing: PVE-side iscsiadm logout returns instantly but
    # QS's session tracker takes seconds to GC. volume_rollback rejects on an
    # active session. The hook must poll sessionEnum until empty BEFORE rollback.
    with_mocks(
        {
            storageVolumeGet      => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeRollback => { id => $VOL_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            hostGet => { id => $HOST_UUID },
            sessionEnum           => [],   # QS-side already idle
        },
        { 'session' => { _error => 'no sessions' } },
        sub {
            my ($ua) = @_;
            $CLASS->volume_snapshot_rollback(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1');

            ok $ua->was_called('sessionEnum'),        'sessionEnum was polled';
            ok $ua->was_called('storageVolumeRollback'), 'rollback API called';

            # Order check: sessionEnum must precede storageVolumeRollback.
            my @reqs = @{ $ua->requests_made };
            my ($i_sess) = grep { $reqs[$_] =~ /sessionEnum/ } 0..$#reqs;
            my ($i_rb)   = grep { $reqs[$_] =~ /storageVolumeRollback/ } 0..$#reqs;
            ok defined $i_sess && defined $i_rb && $i_sess < $i_rb,
                'sessionEnum happens before storageVolumeRollback';
        }
    );
};

# QuantaStor resizes the LUN on rollback only while a host is assigned; PVE's
# deactivate on stop removed ours, so a rollback past a resize kept the larger size.
sub rollback_acl_mocks {
    my ($acl_calls, %over) = @_;
    return {
        storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
        storageVolumeRollback       => { id => $VOL_UUID },
        storageVolumeAclEnum        => [],
        storageVolumeAclAddRemoveEx => sub { push @$acl_calls, $_[0]; return { status => 'ok' } },
        hostGet                     => { id => $HOST_UUID },
        sessionEnum                 => [],
        %over,
    };
}

subtest 'rollback stops if the ACL pre-check is interrupted' => sub {
    my @acl;
    with_mocks(rollback_acl_mocks(\@acl, storageVolumeAclEnum => sub { die "received interrupt\n" }),
        { session => '' }, sub {
            my ($ua) = @_;
            eval { $CLASS->volume_snapshot_rollback(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1') };
            is $@, "received interrupt\n", 'abort propagated';
            is scalar @acl, 0, 'no ACL change';
            ok !$ua->was_called('storageVolumeRollback'), 'no rollback';
        });
};

subtest 'rollback and create_base poll by UUID and report session lookup failures' => sub {
    for my $op (qw(rollback create_base)) {
        my $polls = 0;
        my $check = sub {
            return [ { id => 'busy' } ] unless $polls++;
            return { RestError => 'Session lookup failed [err=189]' };
        };
        with_mocks(rollback_acl_mocks([], sessionEnum => $check),
            { session => { _error => 'no sessions' }, 'node --logout' => '' }, sub {
                my ($ua) = @_;
                eval {
                    $op eq 'rollback'
                        ? $CLASS->volume_snapshot_rollback(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1')
                        : $CLASS->create_base('qs1', make_scfg(), 'vm-100-disk-0');
                };
                like $@, qr/$op: .*vm-100-disk-0.*sessions seen earlier.*err=189/,
                    "$op reports the volume, earlier sessions and last error";
                is $ua->params_for('sessionEnum')->{storageVolume}, $VOL_UUID, "$op polls by UUID";
                ok !$ua->was_called('storageVolumeRollback') && !$ua->was_called('storageVolumeModify'),
                    "$op stops before mutating the volume";
            });
    }
};

subtest 'volume_snapshot_rollback assigns this node only for the rollback' => sub {
    my @acl;
    with_mocks(rollback_acl_mocks(\@acl), { 'session' => { _error => 'no sessions' } }, sub {
        my ($ua, $runner) = @_;
        $CLASS->volume_snapshot_rollback(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1');

        my @seq = map { /qstorapi\/(\w+)/ ? $1 : () } @{ $ua->requests_made };
        @seq = grep { /AclAddRemoveEx|Rollback/ } @seq;
        is_deeply \@seq, [qw(storageVolumeAclAddRemoveEx storageVolumeRollback storageVolumeAclAddRemoveEx)],
            'ACL added, rollback, ACL removed';
        is_deeply [ map { [ @$_{qw(storageVolumeList host modType)} ] } @acl ],
            [ [ $VOL_UUID, $LOCAL_IQN, 0 ], [ $VOL_UUID, $HOST_UUID, 1 ] ],
            'add for this node, remove of this node\'s host';
        ok !$runner->was_called('node --login'), 'no login';
    });
};

subtest 'volume_snapshot_rollback keeps a newly added ACL when keep_acl is set' => sub {
    my @acl;
    with_mocks(rollback_acl_mocks(\@acl), { 'session' => { _error => 'no sessions' } }, sub {
        my ($ua) = @_;
        my $scfg = { %{make_scfg()}, keep_acl => 1 };
        $CLASS->volume_snapshot_rollback($scfg, 'qs1', 'vm-100-disk-0', 'snap1');
        ok $ua->was_called('storageVolumeRollback'), 'rollback ran';
        is_deeply [ map { $_->{modType} } @acl ], [ 0 ], 'ACL added but not removed';
    });
};

for my $case (['revokes', make_scfg(), [1]], ['keeps', { %{make_scfg()}, keep_acl => 1 }, []]) {
    my ($action, $scfg, $mods) = @$case;
    subtest "volume_snapshot_rollback $action an existing iSCSI ACL" => sub {
        my @acl;
        with_mocks(rollback_acl_mocks(\@acl, storageVolumeAclEnum => [{ hostId => $HOST_UUID }]),
            { 'session' => { _error => 'no sessions' } }, sub {
            my ($ua) = @_;
            $CLASS->volume_snapshot_rollback($scfg, 'qs1', 'vm-100-disk-0', 'snap1');
            ok $ua->was_called('storageVolumeRollback'), 'rollback ran';
            is_deeply [ map { $_->{modType} } @acl ], $mods, 'no add; remove only by default';
        });
    };
}

subtest 'volume_snapshot_rollback removes the ACL when the rollback fails' => sub {
    my @acl;
    with_mocks(rollback_acl_mocks(\@acl, storageVolumeRollback => { RestError => 'rollback refused' }),
        { 'session' => { _error => 'no sessions' } }, sub {
        eval { $CLASS->volume_snapshot_rollback(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1') };
        like $@, qr/rollback refused/, 'rollback error propagated';
        is_deeply [ map { $_->{modType} } @acl ], [ 0, 1 ], 'ACL still removed';
    });
};

subtest 'volume_snapshot_rollback retries a transient 5xx ACL add' => sub {
    my @acl;
    my $fails = 1;
    with_mocks(rollback_acl_mocks(\@acl,
            storageVolumeAclAddRemoveEx => sub {
                push @acl, $_[0];
                return $fails-- > 0 ? { _http_error => '500 interrupted by signal' } : { status => 'ok' };
            }),
        { 'session' => { _error => 'no sessions' } }, sub {
        my ($ua) = @_;
        local $PVE::Storage::Custom::QuantaStor::ACL_ADD_RETRY_SECS = 0;
        $CLASS->volume_snapshot_rollback(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1');
        is_deeply [ map { $_->{modType} } @acl ], [ 0, 0, 1 ], 'add retried, then removed';
        ok $ua->was_called('storageVolumeRollback'), 'rollback ran';
    });
};

my ($ts1, $ts2, $ts3) = map { sprintf '%04d-01-01 00:00:%02d+00:00', 2025, $_ } 1 .. 3;

subtest 'rollback verifies scoped sibling IDs before allowing rollback' => sub {
    require JSON::PP;
    my ($parent_arg, @queries);
    my $parent = { id => $VOL_UUID, snapshotIdList => [qw(a B)] };
    my $older = { id => 'b', snapshotParent => $VOL_UUID, isSnapshot => '1',
                  storagePoolId => $POOL_UUID, createdTimeStamp => $ts1 };
    my $target = { %$older, id => 'A', snapshotParent => uc($VOL_UUID), createdTimeStamp => $ts2 };
    my $newer = { %$older, name => 'newer', createdTimeStamp => $ts3 };
    (my $enum_ts = $ts2) =~ s/\+00:00$/Z/;
    my $scoped = [$older, { %$target, createdTimeStamp => $enum_ts }];
    my $full = [$target];
    with_mocks({
        storageVolumeGet => sub {
            return $target if $_[0]->{storageVolume} eq 'vm-100-disk-0_s1';
            $parent_arg = $_[0]->{storageVolume};
            return $parent;
        },
        storageVolumeEnum => sub {
            push @queries, $_[0]->{storageVolumeList};
            return defined $_[0]->{storageVolumeList} ? $scoped : $full;
        },
    }, {}, sub {
        my @args = (make_scfg(), 'qs1', 'vm-100-disk-0', 's1');
        is eval { $CLASS->volume_rollback_is_possible(@args) }, 1, 'all siblings older' or diag $@;
        is $parent_arg, $target->{snapshotParent}, 'looks up the original parent UUID';
        is_deeply \@queries, ['a,B'], 'target and sibling checked together without a full listing';

        @queries = ();
        $parent->{snapshotIdList} = ['a'];
        is eval { $CLASS->volume_rollback_is_possible(@args) }, 1, 'lone snapshot' or diag $@;
        is_deeply \@queries, [], 'no enumeration';

        {
            local $target->{createdTimeStamp} = {};
            eval { $CLASS->volume_rollback_is_possible(@args) };
            like $@, qr/timestamp/, 'rejects a non-scalar timestamp even on a lone target';
        }

        $parent->{snapshotIdList} = [qw(a B)];
        (my $tie = $ts2) =~ s/\+00:00$/.000Z/;
        for my $ts ($ts3, $ts2, $tie) {
            my @blockers;
            $scoped = [$target, { %$newer, createdTimeStamp => $ts }];
            eval { $CLASS->volume_rollback_is_possible(@args, \@blockers) };
            like $@, qr/not the most recent/, "sibling at $ts blocks target at $ts2";
            is_deeply \@blockers, ['newer'], 'reports the blocker';
        }
        is_deeply \@queries, [('a,B') x 3], 'no full listing needed to block';

        @queries = ();
        $scoped = [$target];
        $full = [$target, $newer];
        eval { $CLASS->volume_rollback_is_possible(@args) };
        like $@, qr/not the most recent/, 'full listing finds a newer sibling omitted from the scoped reply';
        is_deeply \@queries, ['a,B', undef], 'missing sibling requires one full listing';
        $full = [$target];
        is eval { $CLASS->volume_rollback_is_possible(@args) }, 1, 'sibling deleted since parent lookup' or diag $@;
        $full = [$older];
        eval { $CLASS->volume_rollback_is_possible(@args) };
        like $@, qr/can't rollback.*target/, 'full listing must contain the target';

        for my $field (qw(snapshotParent isSnapshot createdTimeStamp)) {
            my $partial = { %$newer, storagePoolId => 'other' };
            delete $partial->{$field};
            $full = [$target, $partial];
            eval { $CLASS->volume_rollback_is_possible(@args) };
            like $@, qr/can't rollback/, "listed sibling without $field is not a deletion";
        }

        $full = [$target];
        for my $conflict ($newer, { %$older, snapshotParent => 'other' }) {
            $scoped = [$target, $older, $conflict];
            eval { $CLASS->volume_rollback_is_possible(@args) };
            like $@, qr/conflicting/, 'contradictory scoped siblings cannot authorize rollback';
        }
        $scoped = [];
        $full = [$target, { %$target, id => 'a', createdTimeStamp => $ts3 }];
        eval { $CLASS->volume_rollback_is_possible(@args) };
        like $@, qr/conflicting/, 'contradictory target rows in the full listing block rollback';

        $full = [$target, { %$older, createdTimeStamp => $ts2 }];
        for my $reply (
            [{ %$older, id => 'wrong', name => 'B' }],
            [{ %$older, snapshotParent => 'other' }],
            [{ %$older, isSnapshot => '0' }],
            [{ %$older, createdTimeStamp => undef }],
            { RestError => 'read failed' },
        ) {
            @queries = ();
            $scoped = ref $reply eq 'ARRAY' ? [$target, @$reply] : $reply;
            eval { $CLASS->volume_rollback_is_possible(@args) };
            like $@, qr/not the most recent/, 'full listing finds tied sibling';
            is_deeply \@queries, ['a,B', undef], 'unverified sibling requires one full listing';
        }
        $scoped = { RestError => 'denied [err=26]' };
        eval { $CLASS->volume_rollback_is_possible(@args) };
        like $@, qr/err=26/, 'authentication error propagates';

        $parent->{snapshotIdList} = undef;
        for my $offset ('', '+02:00') {
            local $target->{createdTimeStamp} = $ts2 =~ s/\+00:00$/$offset/r;
            $full = [{ %$target, createdTimeStamp => $ts2 }, $older];
            eval { $CLASS->volume_rollback_is_possible(@args) };
            like $@, qr/timestamp/, 'Get must supply the same explicit offset as the listing';
        }
        for my $bad (JSON::PP::true(), '1', 'not-a-timestamp', $ts1 =~ s/\+00:00$//r) {
            $full = [$target, { %$older, createdTimeStamp => $bad }];
            eval { $CLASS->volume_rollback_is_possible(@args) };
            like $@, qr/timestamp/, 'rejects a malformed sibling timestamp';
        }
        $full = [$target, { %$newer, storagePoolId => 'other' }];
        eval { $CLASS->volume_rollback_is_possible(@args) };
        like $@, qr/not the most recent/, 'parent link outweighs a mismatched pool';
        delete $full->[1]{isSnapshot};
        eval { $CLASS->volume_rollback_is_possible(@args) };
        like $@, qr/cannot verify/, 'a parent link without a snapshot flag still matters';

        for my $flag (undef, {}, JSON::PP::true()) {
            $full = [$target, { id => 'x', storagePoolId => $POOL_UUID, isSnapshot => $flag }];
            eval { $CLASS->volume_rollback_is_possible(@args) };
            like $@, qr/cannot verify/, 'unclassifiable local row without a parent list';
            $full->[1]{storagePoolId} = 'other';
            is $CLASS->volume_rollback_is_possible(@args), 1, 'unrelated foreign row can be ignored';
        }

        $full = [$target, { %$older, createdTimeStamp => undef }];
        for my $ids ([], ['b'], ['a', undef], ['a', []]) {
            @queries = ();
            $parent->{snapshotIdList} = $ids;
            eval { $CLASS->volume_rollback_is_possible(@args) };
            like $@, qr/can't rollback.*timestamp/, 'missing timestamp in full listing blocks rollback';
            is_deeply \@queries, [undef], 'untrusted parent list goes directly to full listing';
        }
    });
};

subtest 'LWP task aborts stop rollback before fallback or mutation' => sub {
    require HTTP::Response;
    my $target = { id => 'a', snapshotParent => $VOL_UUID, isSnapshot => '1', createdTimeStamp => $ts2 };
    my $older = { %$target, id => 'b', createdTimeStamp => $ts1 };
    for my $stage ('parent lookup', 'scoped enum', 'full enum') {
        my $abort = $stage eq 'parent lookup'
            ? 'received interrupt' : "'storage-qs1'-locked command timed out - aborting";
        my $gets = 0;
        my $mocks = rollback_acl_mocks([],
            storageVolumeGet => sub {
                return $target if ++$gets == 1;
                return HTTP::Response->new(500, $abort, ['Client-Warning' => 'Internal response'])
                    if $stage eq 'parent lookup' && $gets == 2;
                return { id => $VOL_UUID } if $stage eq 'full enum';
                return { id => $VOL_UUID, iqn => $VOL_IQN, snapshotIdList => [qw(a b)] };
            },
            storageVolumeEnum => sub {
                return HTTP::Response->new(200, 'OK', ['Client-Aborted' => 'die', 'X-Died' => $abort])
                    if $stage eq 'full enum' || defined $_[0]->{storageVolumeList};
                return [$target, $older];
            },
        );
        with_mocks($mocks, { session => { _error => 'no sessions' } }, sub {
            my ($ua) = @_;
            my @args = (make_scfg(), 'qs1', 'vm-100-disk-0', 's1');
            eval {
                $CLASS->volume_rollback_is_possible(@args);
                $CLASS->volume_snapshot_rollback(@args);
            };
            is $@, "$abort\n", "propagates task abort during $stage";
            is scalar $ua->was_called('storageVolumeEnum'), $stage eq 'parent lookup' ? 0 : 1, 'no further requests';
            ok !$ua->was_called('storageVolumeRollback'), 'no rollback request';
        });
    }
};

subtest 'volume_rollback_is_possible returns 1 for most-recent snap' => sub {
    with_mocks(
        {
            storageVolumeGet  => {
                id => 'snap-uuid', name => 'vm-100-disk-0_snap1',
                createdTimeStamp => $ts1, snapshotParent => $VOL_UUID, isSnapshot => '1',
            },
            storageVolumeEnum => [
                { id => 'snap-uuid', name => 'vm-100-disk-0_snap1',
                  isSnapshot => '1', snapshotParent => $VOL_UUID,
                  createdTimeStamp => $ts1 },
            ],
        },
        {},
        sub {
            my $r = $CLASS->volume_rollback_is_possible(
                make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1', []);
            is $r, 1, 'returns 1 for most-recent snapshot';
        }
    );
};

subtest 'volume_rollback_is_possible dies when enumeration fails' => sub {
    with_mocks(
        {
            storageVolumeGet  => { id => 'snap-uuid', createdTimeStamp => $ts1, snapshotParent => $VOL_UUID },
            storageVolumeEnum => { RestError => 'enumeration failed' },
        },
        {},
        sub {
            eval { $CLASS->volume_rollback_is_possible(make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1', []) };
            like $@, qr/can't rollback.*enumeration failed/, 'blocks rollback and reports the API error';
        }
    );
};

subtest 'volume_rollback_is_possible dies when newer snap exists' => sub {
    with_mocks(
        {
            storageVolumeGet  => {
                id => 'snap1-uuid', name => 'vm-100-disk-0_snap1',
                createdTimeStamp => $ts1,
                snapshotParent   => $VOL_UUID, isSnapshot => '1',
            },
            storageVolumeEnum => [
                { id => 'snap1-uuid', name => 'vm-100-disk-0_snap1',
                  isSnapshot => '1', snapshotParent => $VOL_UUID,
                  createdTimeStamp => $ts1 },
                { id => 'snap2-uuid', name => 'vm-100-disk-0_snap2',
                  isSnapshot => '1', snapshotParent => $VOL_UUID,
                  createdTimeStamp => $ts2 },
            ],
        },
        {},
        sub {
            my @blockers;
            eval {
                $CLASS->volume_rollback_is_possible(
                    make_scfg(), 'qs1', 'vm-100-disk-0', 'snap1', \@blockers);
            };
            like $@, qr/not the most recent snapshot/, 'dies when blocked';
            is $blockers[0], 'vm-100-disk-0_snap2', 'blocker name populated';
        }
    );
};

# ---------------------------------------------------------------------------
# 9c. Fibre Channel transport (transport => 'fc')
# ---------------------------------------------------------------------------
#
# Same plugin hooks, FCManager instead of ISCSIManager. The FC manager reads a
# fixture /sys and /dev tree in a temp dir; the appliance side is the usual
# MockUA. NOTE: the FC transport is not yet validated on hardware — these tests
# pin the intended contract, not observed behaviour.

use File::Temp qw(tempdir);
use File::Path qw(make_path);
use PVE::Storage::QuantaStor::FCManager;

my $FC_DESC = '0123456789abcdef01234567';
my $FC_WWID = '3' . '62000000' . $FC_DESC;

sub make_fc_scfg { my $s = make_scfg(); $s->{transport} = 'fc'; return $s }

sub _fc_write { my ($p, $c) = @_; open my $fh, '>', $p or die $!; print $fh $c; close $fh }

# Returns ($sysfs, $dev) roots populated per %f (fc_hosts, sd, byid) — see t/06.
sub make_fc_tree {
    my (%f) = @_;
    my $root = tempdir(CLEANUP => 1);
    my ($sysfs, $dev) = ("$root/sys", "$root/dev");
    make_path("$sysfs/class/fc_host", "$sysfs/class/scsi_host", "$sysfs/block", "$dev/disk/by-id");
    for my $h (sort keys %{ $f{fc_hosts} // {} }) {
        make_path("$sysfs/class/fc_host/$h", "$sysfs/class/scsi_host/$h");
        _fc_write("$sysfs/class/fc_host/$h/port_name", "$f{fc_hosts}{$h}\n");
        _fc_write("$sysfs/class/scsi_host/$h/scan", '');
    }
    for my $sd (sort keys %{ $f{sd} // {} }) {
        make_path("$sysfs/block/$sd/device");
        _fc_write("$sysfs/block/$sd/device/$_", $_ eq 'wwid' ? "$f{sd}{$sd}\n" : '') for qw(wwid delete rescan);
    }
    _fc_write("$dev/disk/by-id/$_", '') for @{ $f{byid} // [] };
    return ($sysfs, $dev);
}

sub _slurp { my ($p) = @_; open my $fh, '<', $p or die $!; local $/; return scalar <$fh> }

# Like with_mocks, but the transport factory hands out an FCManager over the
# fixture tree. $fc_opts: fc_hosts/sd/byid for the tree, plus optional
# path_exists override.
sub with_fc_mocks {
    my ($ua_responses, $fc_opts, $test_sub) = @_;

    my $ua = Test::QuantaStor::MockUA->new(responses => $ua_responses);
    my $runner = Test::QuantaStor::MockCmdRunner->new(responses => {});
    my ($sysfs, $dev) = make_fc_tree(%$fc_opts);

    no warnings 'redefine';
    local *PVE::Storage::Custom::QuantaStor::_client = sub {
        return PVE::Storage::QuantaStor::APIClient->new(
            host => $API_HOST, username => 'admin', password => 'x',
            _ua => $ua, _sleep => sub { },
        );
    };
    local *PVE::Storage::Custom::QuantaStor::_fc = sub {
        return PVE::Storage::QuantaStor::FCManager->new(
            _sysfs_root => $sysfs, _dev_root => $dev,
            _run_cmd    => $runner->as_coderef,
            _sleep      => sub { },
            ($fc_opts->{path_exists} ? (_path_exists => $fc_opts->{path_exists}) : ()),
        );
    };

    $test_sub->($ua, $runner, $sysfs, $dev);
}

subtest 'FC: options mark transport optional and fixed' => sub {
    my $opts = $CLASS->options();
    ok $opts->{transport}{optional}, 'optional';
    ok $opts->{transport}{fixed},    'fixed after creation';
    is_deeply $CLASS->properties()->{transport}{enum}, ['iscsi', 'fc'], 'enum iscsi|fc';
};

subtest 'FC: activate_storage registers every HBA WWPN under one host' => sub {
    my %seen;
    with_fc_mocks(
        {
            storagePoolGet => { id => $POOL_UUID, size => 1024, freeSpace => 512 },
            hostGet => sub {
                my ($p) = @_;
                $seen{$p->{host}}++;
                return { RestError => 'Failed to locate host with IQN' };
            },
            hostAdd          => { obj => { id => $HOST_UUID } },
            hostInitiatorAdd => { obj => { id => $HOST_UUID } },
        },
        { fc_hosts => { host3 => '0x21000024ff0a0b0c', host5 => '0x21000024ff0a0b0d' } },
        sub {
            my ($ua) = @_;
            $CLASS->activate_storage('qs1', make_fc_scfg(), {});
            is $ua->params_for('hostAdd')->{iqn}, '21000024ff0a0b0c', 'host created with the primary WWPN';
            is $ua->params_for('hostInitiatorAdd')->{iqn}, '21000024ff0a0b0d', 'second WWPN added to the same host';
            is $ua->params_for('hostInitiatorAdd')->{host}, $HOST_UUID, 'by host id';
        }
    );
};

subtest 'FC: _transport picks FCManager only when transport=fc' => sub {
    my $fc    = PVE::Storage::Custom::QuantaStor::_transport(make_fc_scfg(), 'qs1');
    my $iscsi = PVE::Storage::Custom::QuantaStor::_transport(make_scfg(),    'qs1');
    isa_ok $fc,    'PVE::Storage::QuantaStor::FCManager';
    isa_ok $iscsi, 'PVE::Storage::QuantaStor::ISCSIManager';
};

subtest 'FC: path resolves the LUN by WWID under /dev/disk/by-id' => sub {
    with_fc_mocks(
        { storageVolumeGet => { id => $VOL_UUID, deviceDescriptor => $FC_DESC, lun => 7 } },
        { byid => [ "dm-uuid-mpath-$FC_WWID" ] },
        sub {
            my ($ua, $runner, $sysfs, $dev) = @_;
            my ($path, $vmid, $vtype) = $CLASS->path(make_fc_scfg(), 'vm-100-disk-0', 'qs1');
            is $path, "$dev/disk/by-id/dm-uuid-mpath-$FC_WWID", 'multipath by-id path, LUN number irrelevant';
            is $vmid, 100, 'vmid';
        }
    );
};

subtest 'FC: path returns undef device when the volume has no device descriptor' => sub {
    with_fc_mocks(
        { storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN } },
        {},
        sub {
            my ($path, $vmid) = $CLASS->path(make_fc_scfg(), 'vm-100-disk-0', 'qs1');
            is $path, undef, 'no path without descriptor';
            is $vmid, 100, 'vmid still parsed';
        }
    );
};

subtest 'FC: activate_volume grants ACL to the WWPN\'s host, rescans HBAs, waits for the LUN' => sub {
    with_fc_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, deviceDescriptor => $FC_DESC },
            hostGet                     => { id => $HOST_UUID, name => 'pve-node1-pve' },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
        },
        {
            fc_hosts => { host3 => '0x21000024ff0a0b0c', host5 => '0x21000024ff0a0b0d' },
            # LUN "appears" on the second existence check (after the scan).
            path_exists => do { my $n = 0; sub { ++$n > 2 ? 1 : 0 } },
        },
        sub {
            my ($ua, $runner, $sysfs) = @_;
            $CLASS->activate_volume('qs1', make_fc_scfg(), 'vm-100-disk-0', undef, {});
            my $p = $ua->params_for('storageVolumeAclAddRemoveEx');
            # QuantaStor's ACL call resolves IQNs but not WWPNs, so FC passes the host ID.
            is $p->{host},    $HOST_UUID, 'ACL keyed on the host holding the WWPN';
            is $ua->params_for('hostGet')->{host}, '21000024ff0a0b0c', 'host looked up by the primary WWPN';
            is $p->{modType}, 0, 'add';
            is _slurp("$sysfs/class/scsi_host/host3/scan"), '- - -', 'host3 rescanned';
            is _slurp("$sysfs/class/scsi_host/host5/scan"), '- - -', 'host5 rescanned';
            my @cmds = map { $_->{cmd}[0] } @{ $runner->calls_made };
            ok !(grep { $_ eq 'iscsiadm' } @cmds), 'no iscsiadm involved';
            ok scalar(grep { "@{ $_->{cmd} }" eq "multipath -a $FC_WWID" } @{ $runner->calls_made }),
                'WWID whitelisted for multipath';
        }
    );
};

subtest 'FC: activate_volume dies with an FC-specific message when the LUN never appears' => sub {
    with_fc_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, deviceDescriptor => $FC_DESC },
            hostGet                     => sub { $_[0]{host} eq '21000024ff0a0b0c' ? { id => $HOST_UUID } : undef },
            storageVolumeAclEnum        => [{ hostId => $HOST_UUID }],
            storageVolumeAclAddRemoveEx => { status => 'ok' },
        },
        { fc_hosts => { host3 => '0x21000024ff0a0b0c' }, path_exists => sub { 0 } },
        sub {
            my ($ua) = @_;
            local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
            eval { $CLASS->activate_volume('qs1', make_fc_scfg(), 'vm-100-disk-0', undef, {}) };
            like $@, qr/FC multipath map .* did not appear .* zoning/s, 'mentions FC and zoning';
            is scalar($ua->was_called('storageVolumeAclAddRemoveEx')), 1,
                'skipped add re-sent exactly once before giving up';
        }
    );
};

my %FC_LISTED = (
    storageVolumeGet            => { id => $VOL_UUID, deviceDescriptor => $FC_DESC },
    hostGet                     => sub { $_[0]{host} eq '21000024ff0a0b0c' ? { id => $HOST_UUID } : undef },
    storageVolumeAclEnum        => [{ hostId => $HOST_UUID }],
    storageVolumeAclAddRemoveEx => { status => 'ok' },
);

subtest 'FC: activate_volume re-adds a listed ACL when the LUN appears only after it' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    my $ua_ref;
    with_fc_mocks(\%FC_LISTED,
        # The LUN is presented only once the target config is pushed again.
        { fc_hosts => { host3 => '0x21000024ff0a0b0c' }, path_exists => sub { $ua_ref ? acl_adds($ua_ref) : 0 } },
        sub {
            my ($ua, $runner) = @_;
            $ua_ref = $ua;
            no warnings 'redefine';
            local *PVE::Storage::QuantaStor::FCManager::detach = sub { die "FC repair must not detach\n" };
            ok $CLASS->activate_volume('qs1', make_fc_scfg(), 'vm-100-disk-0', undef, {}), 'LUN attached after the re-add';
            is acl_adds($ua), 1, 'ACL re-sent exactly once';
            is $ua->params_for('storageVolumeAclAddRemoveEx')->{host}, $HOST_UUID, 'keyed on the FC host id';
        });
};

subtest 'FC: activate_volume re-adds at most once per cooldown' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    with_fc_mocks(\%FC_LISTED, { fc_hosts => { host3 => '0x21000024ff0a0b0c' }, path_exists => sub { 0 } }, sub {
        my ($ua) = @_;
        eval { $CLASS->activate_volume('qs1', make_fc_scfg(), 'vm-100-disk-0', undef, {}) } for 1 .. 2;
        like $@, qr/FC multipath map .* did not appear/s, 'still fails';
        is acl_adds($ua), 1, 'two failed activations, one re-add';
    });
};

subtest 'FC: activate_volume does not re-add for a failure that is not a missing LUN' => sub {
    local $PVE::Storage::Custom::QuantaStor::ACL_REPAIR_STAMP_DIR = tempdir(CLEANUP => 1);
    with_fc_mocks(\%FC_LISTED, { fc_hosts => { host3 => '0x21000024ff0a0b0c' }, path_exists => sub { 1 } }, sub {
        my ($ua) = @_;
        no warnings 'redefine';
        local *PVE::Storage::QuantaStor::FCManager::attach = sub { die "command 'multipath -a x' failed: exit code 24\n" };
        eval { $CLASS->activate_volume('qs1', make_fc_scfg(), 'vm-100-disk-0', undef, {}) };
        like $@, qr/exit code 24/, 'failure surfaces unchanged';
        is acl_adds($ua), 0, 'no re-add: an exit code is not a refusal on FC';
    });
};

subtest 'FC: activate_volume refuses a volume without a device descriptor' => sub {
    with_fc_mocks(
        { storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN } },
        { fc_hosts => { host3 => '0x21000024ff0a0b0c' } },
        sub {
            my ($ua) = @_;
            eval { $CLASS->activate_volume('qs1', make_fc_scfg(), 'vm-100-disk-0', undef, {}) };
            like $@, qr/no SCSI device identifier/, 'clear error';
            ok !$ua->was_called('storageVolumeAclAddRemoveEx'), 'no ACL change attempted';
        }
    );
};

subtest 'FC: deactivate_volume deletes the SCSI paths, then removes the ACL' => sub {
    with_fc_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, deviceDescriptor => $FC_DESC },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
        },
        {
            fc_hosts => { host3 => '0x21000024ff0a0b0c' },
            sd => { sdb => "naa.62000000$FC_DESC", sdc => "naa.62000000$FC_DESC" },
            byid => [ "dm-uuid-mpath-$FC_WWID" ],
            # by-id link vanishes once the paths are deleted (fixture tree can't
            # do that itself): report present until detach has run.
            path_exists => do { my $n = 0; sub { ++$n <= 1 ? 1 : 0 } },
        },
        sub {
            my ($ua, $runner, $sysfs) = @_;
            # Keep the wait bounded even though the fixture never truly detaches.
            my $scfg = { %{make_fc_scfg()}, keep_acl => 1 };
            $CLASS->deactivate_volume('qs1', $scfg, 'vm-100-disk-0', undef, {});
            ok $runner->was_called("-f $FC_WWID"), 'multipath map flushed';
            is _slurp("$sysfs/block/sdb/device/delete"), '1', 'sdb deleted';
            is _slurp("$sysfs/block/sdc/device/delete"), '1', 'sdc deleted';
            my $p = $ua->params_for('storageVolumeAclAddRemoveEx');
            is $p->{modType}, 1, 'ACL removed despite keep_acl';
            is (($ua->params_for('hostGet') // {})->{host}, '21000024ff0a0b0c', 'host looked up by WWPN');
        }
    );
};

subtest 'FC: free_image refuses a foreign holder on the disk or a partition' => sub {
    for my $case (['sdg/sdg2', 'dm-7'], ['sdg', 'md127']) {
        my ($path, $holder) = @$case;
        with_fc_mocks({ %FC_LISTED, storageVolumeDelete => {} },
            { fc_hosts => { host3 => '0x21000024ff0a0b0c' }, sd => { sdg => "naa.62000000$FC_DESC" } }, sub {
                my ($ua, $runner, $sysfs) = @_;
                make_path("$sysfs/block/$path/holders", "$sysfs/block/dm-7/dm");
                _fc_write("$sysfs/block/$path/holders/$holder", '');
                _fc_write("$sysfs/block/dm-7/dm/uuid", "LVM-guest\n");
                eval { $CLASS->free_image('qs1', make_fc_scfg(), 'vm-100-disk-0', 0) };
                like $@, qr/\Q$holder\E.*refusing to delete paths/, "detach refused $holder on $path";
                is $runner->call_count, 0, 'no multipath flush';
                is _slurp("$sysfs/block/sdg/device/delete"), '', 'SCSI path untouched';
                ok !$ua->was_called('storageVolumeDelete'), 'volume not deleted';
            });
    }
};

subtest 'FC: volume_snapshot_rollback revokes an existing ACL even with keep_acl' => sub {
    my @acl;
    with_fc_mocks(rollback_acl_mocks(\@acl,
            storageVolumeGet     => { id => $VOL_UUID, deviceDescriptor => $FC_DESC },
            storageVolumeAclEnum => [{ hostId => $HOST_UUID }]),
        { fc_hosts => { host3 => '0x21000024ff0a0b0c' } }, sub {
        my ($ua) = @_;
        my $scfg = { %{make_fc_scfg()}, keep_acl => 1 };
        $CLASS->volume_snapshot_rollback($scfg, 'qs1', 'vm-100-disk-0', 'snap1');
        ok $ua->was_called('storageVolumeRollback'), 'rollback ran';
        is_deeply [ map { $_->{modType} } @acl ], [1], 'ACL removed without a redundant add';
    });
};

subtest 'FC: volume_resize rescans each path and resizes the multipath map' => sub {
    with_fc_mocks(
        {
            storageVolumeGet    => { id => $VOL_UUID, deviceDescriptor => $FC_DESC, size => 7 * 1024**3 },
            storageVolumeResize => { status => 'ok' },
        },
        {
            sd => { sdb => "naa.62000000$FC_DESC" },
            byid => [ "dm-uuid-mpath-$FC_WWID" ],
        },
        sub {
            my ($ua, $runner, $sysfs) = @_;
            $CLASS->volume_resize(make_fc_scfg(), 'qs1', 'vm-100-disk-0', 7 * 1024**3, 1);
            ok $ua->was_called('storageVolumeResize'), 'resize requested';
            is _slurp("$sysfs/block/sdb/device/rescan"), '1', 'path rescanned';
            ok $runner->was_called("resize map $FC_WWID"), 'multipathd resize map';
        }
    );
};

# ---------------------------------------------------------------------------
# 11. create_base / clone_image
# ---------------------------------------------------------------------------

subtest 'create_base renames volume and takes template snapshot' => sub {
    my $new_iqn = 'iqn.2009-10.com.osnexus:pool:base-100-disk-0';
    with_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeModify         => { id => $VOL_UUID, iqn => $new_iqn },
            storageVolumeSnapshot       => { id => 'tmpl-snap-uuid' },
            sessionEnum                 => [],   # QS confirms no sessions
        },
        {
            'node --logout' => '',
            'session'       => { _error => 'no sessions' },
            'discovery'     => '',
            'node --login'  => '',
        },
        sub {
            my ($ua, $runner) = @_;
            my $result = $CLASS->create_base('qs1', make_scfg(), 'vm-100-disk-0');
            is $result, 'base-100-disk-0', 'returns new base volname';

            my $mod_p = $ua->params_for('storageVolumeModify');
            is $mod_p->{newName}, 'base-100-disk-0', 'renamed to base-';

            my $snap_p = $ua->params_for('storageVolumeSnapshot');
            is $snap_p->{snapshotName}, 'template-base-100-disk-0', 'template snap created';
        }
    );
};

subtest 'create_base outlasts slow QuantaStor session GC (waits past 30s)' => sub {
    # The server-side session tracker has been measured taking 20s-2min to GC
    # a logged-out session; with the old 30s default wait, `pct template` right
    # after `pct stop` failed flakily. This test runs outside the PVE lock.
    my $now = 0;
    with_mocks(
        {
            storageVolumeGet            => { id => $VOL_UUID, iqn => $VOL_IQN },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeModify         => { id => $VOL_UUID, iqn => 'iqn.2009-10.com.osnexus:pool:base-100-disk-0' },
            storageVolumeSnapshot       => { id => 'tmpl-snap-uuid' },
            sessionEnum                 => sub {
                return $now < 50 ? [ { id => 'lingering-session' } ] : [];
            },
        },
        {
            'node --logout' => '',
            'session'       => { _error => 'no sessions' },
            'discovery'     => '',
            'node --login'  => '',
        },
        sub {
            my $client = PVE::Storage::Custom::QuantaStor::_client();
            $client->{_time}  = sub { $now };
            $client->{_sleep} = sub { $now += $_[0] };
            no warnings 'redefine';
            local *PVE::Storage::Custom::QuantaStor::_client = sub { $client };
            my $result = $CLASS->create_base('qs1', make_scfg(), 'vm-100-disk-0');
            is $result, 'base-100-disk-0', 'conversion succeeded after session cleanup';
            cmp_ok $now, '>=', 50, 'kept polling past the old default';
        }
    );
};

subtest 'clone_image clones template snapshot and logs in' => sub {
    my $clone_iqn = 'iqn.2009-10.com.osnexus:pool:vm-101-disk-0';
    with_mocks(
        {
            storageVolumeClone          => { obj => { id => 'clone-uuid', iqn => $clone_iqn } },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeEnum           => [],
        },
        { 'discovery' => '', 'node --login' => '' },
        sub {
            my ($ua, $runner) = @_;
            my $name = $CLASS->clone_image(make_scfg(), 'qs1', 'base-100-disk-0', 101);
            ok defined $name, 'returns new volume name';
            like $name, qr/^vm-101-disk-/, 'new name has correct vmid';

            my $p = $ua->params_for('storageVolumeClone');
            is $p->{storageVolume}, 'template-base-100-disk-0', 'cloned from template snap';
            ok $runner->was_called('node --login'), 'logged in to clone';
        }
    );
};

subtest 'clone_image moves to the next disk number when the picked name exists' => sub {
    my @tried;
    with_mocks(
        {
            storageVolumeClone => sub {
                my ($params) = @_;
                push @tried, $params->{cloneName};
                return @tried < 2 ? { RestError => $EXISTS_ERR }
                                  : { obj => { id => 'clone-uuid', iqn => 'iqn.x:vm-101-disk-1' } };
            },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeEnum           => [],
        },
        { 'discovery' => '', 'node --login' => '' },
        sub {
            my $name = $CLASS->clone_image(make_scfg(), 'qs1', 'base-100-disk-0', 101);
            is_deeply \@tried, [qw(vm-101-disk-0 vm-101-disk-1)], 'tried consecutive disk numbers';
            is $name, 'vm-101-disk-1', 'returned the name that was cloned';
        }
    );
};

subtest 'clone_image gives up after the name budget' => sub {
    my $calls = 0;
    with_mocks(
        {
            storageVolumeClone => sub { $calls++; return { RestError => $EXISTS_ERR } },
            storageVolumeEnum  => [],
        },
        {},
        sub {
            no warnings 'once';   # fully-qualified knob referenced once here
            local $PVE::Storage::Custom::QuantaStor::ALLOC_NAME_ATTEMPTS = 3;
            eval { $CLASS->clone_image(make_scfg(), 'qs1', 'base-100-disk-0', 101) };
            like $@, qr/err=9/, 'surfaces the final error';
            is $calls, 3, 'stopped at the configured attempt budget';
        }
    );
};

subtest 'clone_image does not retry other clone failures' => sub {
    my $calls = 0;
    with_mocks(
        {
            storageVolumeClone => sub { $calls++; return { RestError => 'Insufficient space in pool [err=12]' } },
            storageVolumeEnum  => [],
        },
        {},
        sub {
            eval { $CLASS->clone_image(make_scfg(), 'qs1', 'base-100-disk-0', 101) };
            like $@, qr/err=12/, 'surfaces the error';
            is $calls, 1, 'no retry';
        }
    );
};

subtest 'clone_image dies on non-base volume' => sub {
    eval { $CLASS->clone_image(make_scfg(), 'qs1', 'vm-100-disk-0', 101) };
    like $@, qr/only works on base images/, 'dies on non-base';
};

# ---------------------------------------------------------------------------
# 12. volume_has_feature
# ---------------------------------------------------------------------------

subtest 'volume_has_feature snapshot on current volume' => sub {
    my $r = $CLASS->volume_has_feature(make_scfg(), 'snapshot', 'qs1', 'vm-100-disk-0');
    ok $r, 'snapshot supported on current';
};

subtest 'volume_has_feature clone only on base' => sub {
    ok  $CLASS->volume_has_feature(make_scfg(), 'clone', 'qs1', 'base-100-disk-0'),
        'clone supported on base';
    ok !$CLASS->volume_has_feature(make_scfg(), 'clone', 'qs1', 'vm-100-disk-0'),
        'clone not supported on current';
};

subtest 'volume_has_feature copy from a snapshot (full clone from snapshot)' => sub {
    ok $CLASS->volume_has_feature(make_scfg(), 'copy', 'qs1', 'vm-100-disk-0', 'snap1'),
        'copy supported on a snapshot';
    ok !$CLASS->volume_has_feature(make_scfg(), 'clone', 'qs1', 'vm-100-disk-0', 'snap1'),
        'linked clone from a snapshot still unsupported';
};

subtest 'storage_can_replicate returns 0' => sub {
    is $CLASS->storage_can_replicate(make_scfg(), 'qs1', 'raw'), 0, 'no replication';
};

# ---------------------------------------------------------------------------
# 13. Container (LXC) rootdir support
# ---------------------------------------------------------------------------
# Multipath (storage option 'multipath')
# ---------------------------------------------------------------------------

my $MP_DESC = 'e773a0fc00fefb16ec9af814';
my $MP_WWID = "362000000$MP_DESC";
my $MP_DEV  = "/dev/disk/by-id/dm-uuid-mpath-$MP_WWID";
my $MP_VOL  = { id => $VOL_UUID, name => 'vm-100-disk-0', iqn => $VOL_IQN, deviceDescriptor => $MP_DESC };
my $MP_ST   = "$PORTAL:3260,1 $VOL_IQN\n10.0.1.1:3260,1 $VOL_IQN\n";
my $MP_SESS = "tcp: [3] $PORTAL:3260,1 $VOL_IQN (non-flash)\ntcp: [5] 10.0.1.1:3260,1 $VOL_IQN (non-flash)\n";

sub mp_scfg { return { %{ make_scfg() }, multipath => 1 } }

# Index of the first recorded command whose signature matches.
sub first_call {
    my ($runner, $re) = @_;
    my $calls = $runner->calls_made;
    for my $i (0 .. $#$calls) { return $i if $calls->[$i]{sig} =~ $re }
    return -1;
}

subtest 'multipath: path returns the dm device derived from deviceDescriptor' => sub {
    with_mocks({ storageVolumeGet => $MP_VOL }, {}, sub {
        my ($path) = $CLASS->path(mp_scfg(), 'vm-100-disk-0', 'qs1');
        is $path, $MP_DEV, 'dm-uuid-mpath path, no session needed';
    });
};

subtest 'multipath: path returns undef when the volume has no deviceDescriptor' => sub {
    with_mocks({ storageVolumeGet => { id => $VOL_UUID, iqn => $VOL_IQN } }, {}, sub {
        my ($path) = $CLASS->path(mp_scfg(), 'vm-100-disk-0', 'qs1');
        ok !defined $path, 'undef, not a die';
    });
};

subtest 'multipath off: path is unchanged (by-path)' => sub {
    with_mocks({ storageVolumeGet => $MP_VOL }, {}, sub {
        my ($path) = $CLASS->path(make_scfg(), 'vm-100-disk-0', 'qs1');
        like $path, qr{^/dev/disk/by-path/ip-}, 'by-path';
    });
};

subtest 'multipath: activate_volume logs in every portal and builds the map' => sub {
    with_mocks(
        { storageVolumeGet => $MP_VOL, storageVolumeAclAddRemoveEx => { status => 'ok' } },
        { discovery => $MP_ST, session => { _error => 'No active sessions' } },
        sub {
            my ($ua, $runner) = @_;
            ok $CLASS->activate_volume('qs1', mp_scfg(), 'vm-100-disk-0', undef, {}), 'activated';
            is $runner->call_count_for('node --login'), 2, 'one login per portal';
            ok $runner->was_called("-a $MP_WWID") && $runner->was_called($MP_WWID), 'map built';
            ok !$runner->was_called('-r'), 'no host-wide multipath -r';
        }
    );
};

subtest 'multipath: re-activation with paths up issues no login' => sub {
    with_mocks(
        { storageVolumeGet => $MP_VOL, storageVolumeAclAddRemoveEx => { status => 'ok' } },
        { discovery => $MP_ST, session => $MP_SESS },
        sub {
            my ($ua, $runner) = @_;
            ok $CLASS->activate_volume('qs1', mp_scfg(), 'vm-100-disk-0', undef, {}), 'activated';
            is $runner->call_count_for('node --login'), 0, 'idempotent';
        }
    );
};

subtest 'multipath: deactivate_volume flushes the map before logging out' => sub {
    with_mocks(
        {
            storageVolumeGet            => $MP_VOL,
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
        },
        { session => [ $MP_SESS, { _error => 'No active sessions' } ] },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->deactivate_volume('qs1', mp_scfg(), 'vm-100-disk-0', undef, {});
            my $flush  = first_call($runner, qr/^-f \Q$MP_WWID\E$/);
            my $logout = first_call($runner, qr/^node --logout$/);
            ok $flush >= 0 && $logout > $flush, 'multipath -f before the first logout';
            is $runner->call_count_for('node --logout'), 2, 'both paths logged out';
            is $ua->params_for('storageVolumeAclAddRemoveEx')->{modType}, 1, 'ACL removed';
        }
    );
};

subtest 'multipath: volume_resize rescans every path and resizes the map' => sub {
    with_mocks(
        { storageVolumeGet => $MP_VOL, storageVolumeResize => { task => { id => 'task-1' } } },
        { session => $MP_SESS },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->volume_resize(mp_scfg(), 'qs1', 'vm-100-disk-0', 6 * 1024**3, 1);
            ok $runner->was_called('session -r 3 --rescan') && $runner->was_called('session -r 5 --rescan'),
                'both sessions rescanned';
            ok $runner->was_called("resize map $MP_WWID"), 'multipathd resize map';
            ok !$runner->was_called('node --rescan'), 'not the single-portal rescan';
        }
    );
};

subtest 'volume_resize propagates cancellation during a path rescan' => sub {
    with_mocks({ storageVolumeGet => $MP_VOL, storageVolumeResize => {} },
        { session => $MP_SESS, 'session -r 3 --rescan' => { _error => "received interrupt\n" } }, sub {
            my (undef, $runner) = @_;
            my $size = eval { $CLASS->volume_resize(mp_scfg(), 'qs1', 'vm-100-disk-0', 6 * 1024**3, 1) };
            like $@, qr/\Areceived interrupt/, 'rescan abort propagated';
            is $size, undef, 'no successful resize result';
            ok !$runner->was_called('session -r 5 --rescan'), 'no further rescans';
        });
};

subtest 'multipath: volume_snapshot_rollback flushes and logs out every path' => sub {
    with_mocks(
        {
            storageVolumeGet         => $MP_VOL,
            sessionEnum              => [],
            storageVolumeRollback    => { status => 'ok' },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            hostGet => { id => $HOST_UUID },
        },
        { session => [ $MP_SESS, $MP_SESS, $MP_SESS, { _error => 'No active sessions' } ] },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->volume_snapshot_rollback(mp_scfg(), 'qs1', 'vm-100-disk-0', 'snap1');
            ok $runner->was_called("-f $MP_WWID"), 'map flushed';
            is $runner->call_count_for('node --logout'), 2, 'both paths logged out';
        }
    );
};

subtest 'multipath: free_image tears down every path' => sub {
    with_mocks(
        {
            storageVolumeGet            => $MP_VOL,
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeDelete         => { status => 'ok' },
        },
        { session => [ $MP_SESS, { _error => 'No active sessions' } ] },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->free_image('qs1', mp_scfg(), 'vm-100-disk-0', 0);
            ok $runner->was_called("-f $MP_WWID"), 'map flushed';
            is $runner->call_count_for('node --logout'), 2, 'both paths logged out';
            ok $ua->was_called('storageVolumeDelete'), 'volume deleted';
        }
    );
};

subtest 'multipath: create_base takes every path down and brings the base up on every path' => sub {
    my $base_iqn = 'iqn.2009-10.com.osnexus:pool:base-100-disk-0';
    with_mocks(
        {
            storageVolumeGet => sub {
                my ($p) = @_;
                return ($p->{storageVolume} // '') =~ /^base-/
                    ? { %$MP_VOL, name => 'base-100-disk-0', iqn => $base_iqn }
                    : $MP_VOL;
            },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeModify         => { id => $VOL_UUID },
            storageVolumeSnapshot       => { id => 'tmpl-snap-uuid' },
            sessionEnum                 => [],
        },
        {
            session   => [ $MP_SESS, { _error => 'No active sessions' } ],
            discovery => "$PORTAL:3260,1 $base_iqn\n10.0.1.1:3260,1 $base_iqn\n",
        },
        sub {
            my ($ua, $runner) = @_;
            is $CLASS->create_base('qs1', mp_scfg(), 'vm-100-disk-0'), 'base-100-disk-0', 'converted';
            my $flush  = first_call($runner, qr/^-f \Q$MP_WWID\E$/);
            my $logout = first_call($runner, qr/^node --logout$/);
            ok $flush >= 0 && $logout > $flush, 'map flushed before logout';
            is $runner->call_count_for('node --logout'), 2, 'both old paths logged out';
            is $runner->call_count_for('node --login'), 2, 'base logged in on both portals';
        }
    );
};

subtest 'multipath: clone_image brings the clone up on every path' => sub {
    my $clone_iqn = 'iqn.2009-10.com.osnexus:pool:vm-101-disk-0';
    with_mocks(
        {
            storageVolumeClone          => { obj => { id => 'clone-uuid', iqn => $clone_iqn } },
            storageVolumeGet            => { id => 'clone-uuid', iqn => $clone_iqn, deviceDescriptor => $MP_DESC },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeEnum           => [],
        },
        {
            discovery => "$PORTAL:3260,1 $clone_iqn\n10.0.1.1:3260,1 $clone_iqn\n",
            session   => { _error => 'No active sessions' },
        },
        sub {
            my ($ua, $runner) = @_;
            $CLASS->clone_image(mp_scfg(), 'qs1', 'base-100-disk-0', 101);
            ok $ua->was_called('storageVolumeGet'), 'clone re-fetched for its deviceDescriptor';
            is $runner->call_count_for('node --login'), 2, 'logged in on both portals';
            ok $runner->was_called($MP_WWID), 'map built';
        }
    );
};

# ---------------------------------------------------------------------------

subtest 'volume_snapshot_needs_fsfreeze returns 1' => sub {
    # CT rootfs is a live ext4 on the LUN; PVE must freeze it before we snapshot
    # the QuantaStor volume so the snapshot is filesystem-consistent (as RBD does).
    is $CLASS->volume_snapshot_needs_fsfreeze(), 1, 'fsfreeze required before snapshot';
};

subtest 'container rootfs volume is handled like a raw VM disk' => sub {
    # A container's root filesystem lives on the same raw vm-<vmid>-disk-N LUN
    # shape as a VM disk (no subvol-* / format subvol for block storage), so it
    # flows through the identical parse/alloc/feature paths.
    my @r = $CLASS->parse_volname('vm-200-disk-0');
    is $r[0], 'images', 'CT rootfs parses with the images vtype (raw block volume)';
    is $r[6], 'raw',    'CT rootfs format is raw';

    ok $CLASS->volume_has_feature(make_scfg(), 'snapshot', 'qs1', 'vm-200-disk-0'),
        'snapshot supported on a CT rootfs volume';

    with_mocks(
        { storageVolumeCreate => { id => $VOL_UUID, name => 'vm-200-disk-0' } },
        {},
        sub {
            my ($ua) = @_;
            my $name = $CLASS->alloc_image('qs1', make_scfg(), 200, 'raw', undef, 8192);
            like $name, qr/^vm-200-disk-/, 'alloc_image creates a raw CT rootfs LUN';
            ok $ua->was_called('storageVolumeCreate'), 'create API called for CT rootfs';
        }
    );
};

# ---------------------------------------------------------------------------
# volume_prefix (several clusters sharing one pool)
# ---------------------------------------------------------------------------

sub px_scfg { return { %{ make_scfg() }, volume_prefix => 'cA-' } }

subtest 'volume_prefix is optional and fixed after add' => sub {
    my $opt = $CLASS->options()->{volume_prefix};
    ok $opt->{optional}, 'optional';
    ok $opt->{fixed},    'fixed';
};

subtest 'volume_prefix pattern follows QuantaStor name rules' => sub {
    my $prop = $CLASS->properties()->{volume_prefix};
    my $pat  = $prop->{pattern};
    for my $ok (qw(cA- clusterA- c1. x_ 9 vm- base-x template tmpl- c-vm-x)) {
        like $ok, qr/^$pat$/, "'$ok' accepted";
    }
    # Starting like a PVE volume; 'vm-<n>-' inside (storage 'c-' would list
    # 'c-vm-7-vm-100-disk-0' as VM 7's disk); ending in 'template-' (names
    # would match template snapshots of the storage without that ending).
    for my $bad ('-a', '_a', 'a b', 'a/', 'a:', 'vm-1-', 'base-12', 'subvol-3-x',
                 'c-vm-7-', 'x.basevol-12-', 'template-', 'cA-template-') {
        unlike $bad, qr/^$pat$/, "'$bad' rejected";
    }
    is $prop->{maxLength}, 32, 'length capped so the snapshot name stays within 128';
};

subtest 'list_images shows only its own prefix, with the prefix stripped' => sub {
    with_mocks(
        {
            storageVolumeEnum => [
                map { { id => $_, name => $_, size => 1, storagePoolId => $POOL_UUID,
                        isSnapshot => '0' } }
                    qw(cA-vm-100-disk-0 cB-vm-100-disk-0 vm-100-disk-1 cA-base-101-disk-0),
            ],
        },
        {},
        sub {
            my @ids = sort map { $_->{volid} }
                @{ $CLASS->list_images('qs1', px_scfg(), undef, undef, {}) };
            is_deeply \@ids, ['qs1:base-101-disk-0', 'qs1:vm-100-disk-0'], 'prefixed storage';

            @ids = sort map { $_->{volid} }
                @{ $CLASS->list_images('qs1', make_scfg(), undef, undef, {}) };
            is_deeply \@ids, ['qs1:vm-100-disk-1'], 'unprefixed storage sees no prefixed volume';
        }
    );
};

subtest 'alloc_image creates the prefixed name and returns the PVE name' => sub {
    my @tried;
    with_mocks(
        {
            storageVolumeCreate => sub {
                push @tried, $_[0]{name};
                return @tried < 2 ? { RestError => $EXISTS_ERR } : { id => $VOL_UUID };
            },
        },
        {},
        sub {
            # A prefix ending in a digit: the err=9 retry still bumps the disk number.
            my $scfg = { %{ make_scfg() }, volume_prefix => 'c7' };
            my $name = $CLASS->alloc_image('qs1', $scfg, 100, 'raw', undef, 10240);
            is_deeply \@tried, [qw(c7vm-100-disk-0 c7vm-100-disk-1)], 'prefixed names tried';
            is $name, 'vm-100-disk-1', 'PVE volname has no prefix';
        }
    );
};

subtest 'path and snapshots use the prefixed name' => sub {
    with_mocks(
        {
            storageVolumeGet      => { id => $VOL_UUID, iqn => $VOL_IQN },
            storageVolumeSnapshot => { id => 'snap-uuid' },
        },
        {},
        sub {
            my ($ua) = @_;
            $CLASS->path(px_scfg(), 'vm-100-disk-0', 'qs1', 'snap1');
            is $ua->params_for('storageVolumeGet')->{storageVolume}, 'cA-vm-100-disk-0_snap1',
                'path looks up the prefixed snapshot volume';

            $CLASS->volume_snapshot(px_scfg(), 'qs1', 'vm-100-disk-0', 'snap1');
            my $p = $ua->params_for('storageVolumeSnapshot');
            is $p->{storageVolume}, 'cA-vm-100-disk-0',       'source volume';
            is $p->{snapshotName},  'cA-vm-100-disk-0_snap1', 'snapshot name';
        }
    );
};

subtest 'create_base and clone_image use prefixed QuantaStor names' => sub {
    my @got;
    with_mocks(
        {
            storageVolumeGet            => sub { push @got, $_[0]{storageVolume};
                                                 return { id => $VOL_UUID, iqn => $VOL_IQN } },
            hostGet                     => { id => $HOST_UUID },
            storageVolumeAclAddRemoveEx => { status => 'ok' },
            storageVolumeModify         => { id => $VOL_UUID },
            storageVolumeSnapshot       => { id => 'tmpl-snap-uuid' },
            storageVolumeClone          => { obj => { id => 'clone-uuid', iqn => $VOL_IQN } },
            sessionEnum                 => [],
        },
        {
            'node --logout' => '',
            'session'       => { _error => 'no sessions' },
            'discovery'     => '',
            'node --login'  => '',
        },
        sub {
            my ($ua) = @_;
            is $CLASS->create_base('qs1', px_scfg(), 'vm-100-disk-0'), 'base-100-disk-0',
                'create_base returns the PVE name';
            is_deeply \@got, [qw(cA-vm-100-disk-0 cA-base-100-disk-0)], 'looked up prefixed names';
            is $ua->params_for('storageVolumeModify')->{newName}, 'cA-base-100-disk-0', 'renamed';
            my $s = $ua->params_for('storageVolumeSnapshot');
            is $s->{storageVolume}, 'cA-base-100-disk-0',          'template taken of the base';
            is $s->{snapshotName},  'cA-template-base-100-disk-0', 'template snapshot name';

            is $CLASS->clone_image(px_scfg(), 'qs1', 'base-100-disk-0', 101), 'vm-101-disk-0',
                'clone_image returns the PVE name';
            my $c = $ua->params_for('storageVolumeClone');
            is $c->{storageVolume}, 'cA-template-base-100-disk-0', 'cloned from the template';
            is $c->{cloneName},     'cA-vm-101-disk-0',            'clone name';
        }
    );
};

subtest 'free_image aborts before volume_delete when multipath flush_map is busy' => sub {
    my $deleted = 0;
    my $wwid = '3620000000102030405060708090a0b0c';
    with_mocks(
        {
            storageVolumeGet    => { id => $VOL_UUID, name => 'vm-100-disk-0', iqn => $VOL_IQN,
                                     deviceDescriptor => '0102030405060708090a0b0c' },
            storageVolumeDelete => sub { $deleted++; return {} },
        },
        {
            "-f $wwid" => { _error => 'map in use (EBUSY)' },
        },
        sub {
            eval { $CLASS->free_image('qs1', { %{ make_scfg() }, multipath => 1 }, 'vm-100-disk-0') };
            like $@, qr/still in use/, 'propagates busy-map teardown error';
            is $deleted, 0, 'refuses to delete volume while multipath map is still open';
        }
    );
};

# ---------------------------------------------------------------------------
done_testing();
