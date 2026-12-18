#!/usr/bin/perl
use strict;
use warnings;

# ---------------------------------------------------------------------------
# Ensure our source tree and test lib are on @INC before anything else loads.
# ---------------------------------------------------------------------------
use FindBin qw($Bin);
use lib "$Bin/../src/perl5";
use lib "$Bin/lib";

use Test::More;
use JSON::PP ();
my $true = JSON::PP::true();
use Test::QuantaStor::MockUA;
use PVE::Storage::QuantaStor::APIClient;

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

sub make_client {
    my (%ua_responses) = @_;
    my $ua = Test::QuantaStor::MockUA->new(responses => \%ua_responses);
    return (
        PVE::Storage::QuantaStor::APIClient->new(
            host     => '10.0.0.1',
            username => 'admin',
            password => 'secret',
            _ua      => $ua,
        ),
        $ua,
    );
}

# ---------------------------------------------------------------------------
# 1. Constructor validation
# ---------------------------------------------------------------------------

subtest 'constructor requires host' => sub {
    eval {
        PVE::Storage::QuantaStor::APIClient->new(username => 'a', password => 'b');
    };
    like $@, qr/host.*required/i, 'dies without host';
};

subtest 'constructor requires username' => sub {
    eval {
        PVE::Storage::QuantaStor::APIClient->new(host => 'x', password => 'b');
    };
    like $@, qr/username.*required/i, 'dies without username';
};

subtest 'constructor requires password' => sub {
    eval {
        PVE::Storage::QuantaStor::APIClient->new(host => 'x', username => 'a');
    };
    like $@, qr/password.*required/i, 'dies without password';
};

subtest 'constructor uses default port 8153' => sub {
    my ($client) = make_client();
    is $client->{port}, 8153, 'default port is 8153';
};

subtest 'constructor accepts custom port' => sub {
    my $ua = Test::QuantaStor::MockUA->new(responses => {});
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'x', username => 'a', password => 'b',
        port => 9000, _ua => $ua,
    );
    is $client->{port}, 9000, 'custom port stored';
};

# ---------------------------------------------------------------------------
# 1b. SSL verification wiring
# ---------------------------------------------------------------------------
# These tests don't inject _ua so the real LWP::UserAgent is built; we then
# inspect ssl_opts via its getter form to assert the right options were set.

subtest 'ssl_verify=0 disables verification (default)' => sub {
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'x', username => 'a', password => 'b',
    );
    my $ua = $client->_ua;
    is $ua->ssl_opts('SSL_verify_mode'), 0, 'SSL_verify_mode=0';
    is $ua->ssl_opts('verify_hostname'), 0, 'verify_hostname=0';
};

subtest 'ssl_verify=1 enables verification against system CA bundle' => sub {
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'x', username => 'a', password => 'b',
        ssl_verify => 1,
    );
    my $ua = $client->_ua;
    is $ua->ssl_opts('SSL_verify_mode'), 1, 'SSL_verify_mode=1';
    is $ua->ssl_opts('verify_hostname'), 1, 'verify_hostname=1';
};

subtest 'ca_cert path enables verification with custom CA' => sub {
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'x', username => 'a', password => 'b',
        ca_cert => '/etc/ssl/certs/my-ca.pem',
    );
    my $ua = $client->_ua;
    is $ua->ssl_opts('SSL_ca_file'),    '/etc/ssl/certs/my-ca.pem', 'SSL_ca_file set';
    is $ua->ssl_opts('verify_hostname'), 1, 'verify_hostname=1';
};

# ---------------------------------------------------------------------------
# 1c. Preemptive HTTP Basic auth
#
# Regression guard: the client MUST attach an Authorization: Basic header to
# every request up front rather than relying on $ua->credentials()
# challenge-response, which silently sends nothing when QuantaStor issues no
# 401 challenge (or one whose realm != the hardcoded string) — surfacing as a
# misleading [err=26] Authentication check failed despite correct creds.
# ---------------------------------------------------------------------------

subtest 'preemptive Authorization: Basic header is set on the real UA' => sub {
    use MIME::Base64 qw(decode_base64);

    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'x', username => 'admin', password => 's3cr3t',
    );
    my $ua = $client->_ua;

    my $hdr = $ua->default_header('Authorization');
    ok defined $hdr && length $hdr, 'Authorization header is present';
    like $hdr, qr/^Basic \S+$/, 'header is Basic <token>';

    (my $token = $hdr) =~ s/^Basic //;
    is decode_base64($token), 'admin:s3cr3t', 'token decodes to user:pass';

    # The token must be a single unbroken line — encode_base64 inserts a
    # newline every 76 chars by default, which would corrupt the header for
    # long credentials. The second arg to encode_base64 ('') suppresses it.
    unlike $token, qr/\s/, 'token contains no embedded whitespace/newlines';
};

subtest 'long credentials produce a single-line token' => sub {
    my $long = 'p' x 200;   # long enough to trip encode_base64's 76-char wrap
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'x', username => 'admin', password => $long,
    );
    my $hdr = $client->_ua->default_header('Authorization');
    unlike $hdr, qr/\n/, 'no newline in header even for long passwords';
};

# ---------------------------------------------------------------------------
# 2. pool_get
# ---------------------------------------------------------------------------

subtest 'pool_get returns pool data' => sub {
    my ($client, $ua) = make_client(
        storagePoolGet => { id => 'pool-uuid', name => 'tank', size => 2048, freeSpace => 1024 },
    );

    my $pool = $client->pool_get('pool-uuid');
    is $pool->{id},        'pool-uuid', 'pool id';
    is $pool->{name},      'tank',      'pool name';
    is $pool->{size},      2048,        'pool size';
    is $pool->{freeSpace}, 1024,        'pool freeSpace';

    ok $ua->was_called('storagePoolGet'), 'called storagePoolGet';
    my $params = $ua->params_for('storagePoolGet');
    is $params->{storagePool}, 'pool-uuid', 'passed storagePool param';
};

subtest 'pool_get requires pool_id' => sub {
    my ($client) = make_client();
    eval { $client->pool_get('') };
    like $@, qr/pool_id.*required/i, 'dies with empty pool_id';
};

subtest 'pool_get dies on HTTP error' => sub {
    my ($client) = make_client(
        storagePoolGet => { _http_error => '500 Internal Server Error' },
    );
    eval { $client->pool_get('pool-uuid') };
    like $@, qr/failed.*500/i, 'dies with HTTP error message';
};

subtest 'pool_enum returns array' => sub {
    my ($client) = make_client(storagePoolEnum => [
        { name => 'pool-1', id => 'uuid-1', status => 'ONLINE', isActive => $true},
        { name => 'pool-2', id => 'uuid-2', status => 'ONLINE', isActive => $true},
    ]);
    my $result = $client->pool_enum();
    is ref($result), 'ARRAY', 'returns arrayref';
    is scalar @$result, 2, 'two pools returned';
    is $result->[0]{name}, 'pool-1', 'first pool name';
};

# ---------------------------------------------------------------------------
# 3. volume_enum
# ---------------------------------------------------------------------------

subtest 'scoped volume_enum handles ignored filters, duplicate IDs and malformed replies' => sub {
    my @batches;
    my $filtered = 0;
    my ($client) = make_client(storageVolumeEnum => sub {
        my $batch = $_[0]->{storageVolumeList};
        push @batches, $batch;
        return [{ id => 'V1' }, { id => 'v51' }] unless $filtered;
        return $batch eq 'v51' ? [{ id => 'v51' }] : [{ id => 'V1' }, { id => 'v1' }, { id => 'b', name => 'v2' }];
    });
    my @ids = map { "v$_" } 1 .. 51;
    is_deeply $client->volume_enum(\@ids), [{ id => 'V1' }, { id => 'v51' }], 'each ID once';
    is_deeply \@batches, [join(',', @ids[0 .. 49]), undef], 'ignored filter triggers an unscoped request';
    @batches = ();
    $filtered = 1;
    is_deeply [map { $_->{id} } @{$client->volume_enum(\@ids)}], [qw(V1 b v51)], 'deduplicates scoped IDs';
    is_deeply \@batches, [join(',', @ids[0 .. 49]), 'v51'], 'matching IDs and names allow the next batch';
    for my $bad (undef, 'invalid') {
        ($client) = make_client(storageVolumeEnum => sub { $bad });
        eval { $client->volume_enum(['a']) };
        like $@, qr/unexpected response type/, 'invalid listing is not empty';
        ($client) = make_client(storageVolumeEnum => [$bad]);
        for my $scope (undef, ['a']) {
            eval { $client->volume_enum($scope) };
            like $@, qr/invalid volume/, 'non-object row rejected';
        }
    }
    ($client) = make_client(storageVolumeEnum => sub {
        return $_[0]->{storageVolumeList} ? [{ id => 'extra' }] : [{ id => 'a' }, undef];
    });
    eval { $client->volume_enum(['a']) };
    like $@, qr/invalid volume/, 'malformed fallback listing rejected';
};

subtest 'volume_enum returns list' => sub {
    my @vols = (
        { id => 'v1', name => 'vm-100-disk-0', size => 10240, storagePoolId => 'pool-uuid' },
        { id => 'v2', name => 'vm-101-disk-0', size => 20480, storagePoolId => 'pool-uuid' },
    );
    my ($client, $ua) = make_client(storageVolumeEnum => \@vols);

    my $result = $client->volume_enum();
    is scalar @$result, 2, 'returns 2 volumes';
    is $result->[0]{name}, 'vm-100-disk-0', 'first volume name';
    is $result->[1]{name}, 'vm-101-disk-0', 'second volume name';

    ok $ua->was_called('storageVolumeEnum'), 'called storageVolumeEnum';
};

# ---------------------------------------------------------------------------
# 4. volume_get
# ---------------------------------------------------------------------------

subtest 'volume_get returns volume object' => sub {
    my $vol = { id => 'v1', name => 'vm-100-disk-0', iqn => 'iqn.2009-10.com.osnexus:p:vm-100-disk-0' };
    my ($client, $ua) = make_client(storageVolumeGet => $vol);

    my $result = $client->volume_get('vm-100-disk-0');
    is $result->{id},   'v1',          'volume id';
    is $result->{name}, 'vm-100-disk-0', 'volume name';
    is $result->{iqn},  'iqn.2009-10.com.osnexus:p:vm-100-disk-0', 'volume iqn';

    my $params = $ua->params_for('storageVolumeGet');
    is $params->{storageVolume}, 'vm-100-disk-0', 'passed storageVolume param';
};

subtest 'volume_get requires vol' => sub {
    my ($client) = make_client();
    eval { $client->volume_get('') };
    like $@, qr/vol.*required/i, 'dies with empty vol';
};

subtest 'volume_get surfaces API RestError' => sub {
    my ($client) = make_client(
        storageVolumeGet => { RestError => 'Volume not found' },
    );
    eval { $client->volume_get('no-such-vol') };
    like $@, qr/Volume not found/, 'API error propagated';
};

subtest 'volume_get_or_undef returns undef on QS not-found error' => sub {
    my ($client) = make_client(
        storageVolumeGet => { RestError =>
            'WebFault(Server raised fault: _fault_Specified StorageVolume object vm-99-disk-0_my-pool_get could not be found. [err=5]_/fault_)' },
    );
    my $vol = eval { $client->volume_get_or_undef('vm-99-disk-0_my-pool_get') };
    is $@, '', 'pool_get in a volume name is not a pool lookup';
    is $vol, undef, 'returns undef when QS reports volume missing';
};

subtest 'volume_get_or_undef returns volume when present' => sub {
    my ($client) = make_client(
        storageVolumeGet => { id => 'vol-uuid', name => 'vm-100-disk-0' },
    );
    my $vol = $client->volume_get_or_undef('vm-100-disk-0');
    is $vol->{id}, 'vol-uuid', 'returns the volume hash';
};

subtest 'volume_get_or_undef propagates non-not-found errors' => sub {
    my ($client) = make_client(
        storageVolumeGet => { RestError => 'Authentication failed' },
    );
    eval { $client->volume_get_or_undef('vm-100-disk-0') };
    like $@, qr/Authentication failed/, 'non-not-found errors still die';
};

subtest 'volume_get_or_undef respects the error code over generic not-found text' => sub {
    my ($client) = make_client(
        storageVolumeGet => { RestError => 'Backend could not be found. [err=500]' },
    );
    eval { $client->volume_get_or_undef('vm-100-disk-0') };
    like $@, qr/err=500/, 'a backend failure is not a missing volume';
};

subtest 'volume_get falls back to pool-scoped enum on multiple matches' => sub {
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        storageVolumeGet  => { RestError => 'multiple matches found for specified query' },
        storagePoolGet    => { id => 'pool-uuid-1' },
        storageVolumeEnum => [
            { id => 'vol-in-pool-1', name => 'vm-100-disk-0', storagePoolId => 'pool-uuid-1' },
            { id => 'vol-in-pool-2', name => 'vm-100-disk-0', storagePoolId => 'pool-uuid-2' },
        ],
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'secret',
        pool_id => 'pool-uuid-1',
        _ua => $ua,
    );
    my $vol = $client->volume_get('vm-100-disk-0');
    is $vol->{id}, 'vol-in-pool-1', 'returns volume from correct pool';
};

subtest 'volume_get_or_undef returns undef when name collides across pools but is absent from ours' => sub {
    # storageVolumeGet says "multiple matches" (name exists elsewhere), but the
    # pool-scoped enum finds no match in OUR pool. The idempotent delete path
    # must treat this as not-found, not hard-die.
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        storageVolumeGet  => { RestError => 'multiple matches found for specified query' },
        storagePoolGet    => { id => 'pool-uuid-1' },
        storageVolumeEnum => [
            { id => 'vol-in-pool-2', name => 'vm-100-disk-0', storagePoolId => 'pool-uuid-2' },
        ],
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'secret',
        pool_id => 'pool-uuid-1',
        _ua => $ua,
    );
    my $vol = $client->volume_get_or_undef('vm-100-disk-0');
    is $vol, undef, 'returns undef (not a die) for cross-pool absent volume';
};

# ---------------------------------------------------------------------------
# 5. volume_create
# ---------------------------------------------------------------------------

subtest 'volume_create sends correct params' => sub {
    my $new_vol = { id => 'new-uuid', name => 'vm-100-disk-0' };
    my ($client, $ua) = make_client(storageVolumeCreate => $new_vol);

    my $result = $client->volume_create('vm-100-disk-0', 10240, 'pool-uuid');
    is $result->{id},   'new-uuid',     'returned new volume id';
    is $result->{name}, 'vm-100-disk-0', 'returned new volume name';

    my $params = $ua->params_for('storageVolumeCreate');
    is $params->{name},            'vm-100-disk-0',        'name param';
    is $params->{size},            10240 * 1024,           'size converted KB->bytes';
    is $params->{provisionableId}, 'pool-uuid',            'pool param';
    is $params->{thinProvisioned}, 'true',                 'thin provisioned by default';
    like $params->{description},   qr/Proxmox/,            'description set';
};

subtest 'volume_create with thin => 0 requests thick provisioning' => sub {
    my ($client, $ua) = make_client(
        storageVolumeCreate => { id => 'x', name => 'vol' },
    );
    $client->volume_create('vol', 1024, 'pool', thin => 0);
    my $params = $ua->params_for('storageVolumeCreate');
    is $params->{thinProvisioned}, 'false', 'thick provisioning requested';
};

subtest 'volume_create requires name' => sub {
    my ($client) = make_client();
    eval { $client->volume_create('', 1024, 'pool') };
    like $@, qr/name.*required/i, 'dies without name';
};

subtest 'volume_create requires positive size' => sub {
    my ($client) = make_client();
    eval { $client->volume_create('vol', 0, 'pool') };
    like $@, qr/size_kb.*required/i, 'dies with zero size';
};

subtest 'volume_create accepts custom description' => sub {
    my ($client, $ua) = make_client(
        storageVolumeCreate => { id => 'x', name => 'vol' },
    );
    $client->volume_create('vol', 1024, 'pool', description => 'My Volume');
    my $params = $ua->params_for('storageVolumeCreate');
    is $params->{description}, 'My Volume', 'custom description used';
};

# ---------------------------------------------------------------------------
# 6. volume_delete
# ---------------------------------------------------------------------------

subtest 'volume_delete defaults to safe (non-force, non-cascade)' => sub {
    my ($client, $ua) = make_client(storageVolumeDelete => { status => 'ok' });

    $client->volume_delete('vol-uuid');

    my $params = $ua->params_for('storageVolumeDelete');
    is $params->{storageVolumeList}, 'vol-uuid', 'vol_id passed';
    is $params->{deleteOptions},     0,          'deleteOptions=0 (no cascade) by default';
    is $params->{flags},             0,          'flags=0 (no force) by default';
};

subtest 'a lost delete reply invalidates the named path before dispatch' => sub {
    my ($client) = make_client(
        storageVolumeDelete => sub { die "lost reply\n" },
        storageVolumeGet => { iqn => 'replacement' },
    );
    my $id = '11111111-2222-3333-4444-555555555555';
    $client->remember_path('disk', { id => $id, iqn => 'original' });
    eval { $client->volume_delete($id) };
    is $@, "lost reply\n", 'delete dispatched by UUID';
    is $client->volume_for_path('disk')->{iqn}, 'replacement', 'no stale IQN';
};

subtest 'volume_delete accepts destructive override' => sub {
    my ($client, $ua) = make_client(storageVolumeDelete => { status => 'ok' });
    $client->volume_delete('vol-uuid', delete_options => 4, flags => 2);
    my $params = $ua->params_for('storageVolumeDelete');
    is $params->{deleteOptions}, 4, 'cascade requested';
    is $params->{flags},         2, 'force requested';
};

# ---------------------------------------------------------------------------
# 7. volume_modify
# ---------------------------------------------------------------------------

subtest 'volume_modify sends correct params' => sub {
    my ($client, $ua) = make_client(
        storageVolumeModify => { id => 'v1', name => 'base-100-disk-0' },
    );

    $client->volume_modify('v1', 'base-100-disk-0');

    my $params = $ua->params_for('storageVolumeModify');
    is $params->{storageVolume}, 'v1',             'vol_id passed';
    is $params->{newName},       'base-100-disk-0', 'new name passed';
};

# ---------------------------------------------------------------------------
# 8. volume_snapshot
# ---------------------------------------------------------------------------

subtest 'volume_snapshot sends correct params' => sub {
    my ($client, $ua) = make_client(
        storageVolumeSnapshot => { id => 'snap-uuid' },
    );

    $client->volume_snapshot('vm-100-disk-0', 'vm-100-disk-0_snap1');

    my $params = $ua->params_for('storageVolumeSnapshot');
    is $params->{storageVolume}, 'vm-100-disk-0',       'vol_name passed';
    is $params->{snapshotName},  'vm-100-disk-0_snap1', 'snap_name passed';
};

# ---------------------------------------------------------------------------
# 9. volume_rollback
# ---------------------------------------------------------------------------

subtest 'volume_rollback sends correct params' => sub {
    my ($client, $ua) = make_client(
        storageVolumeRollback => { id => 'v1' },
    );

    $client->volume_rollback('v1-uuid', 'vm-100-disk-0_snap1');

    my $params = $ua->params_for('storageVolumeRollback');
    is $params->{storageVolume},  'v1-uuid',             'vol_id passed';
    is $params->{snapshotVolume}, 'vm-100-disk-0_snap1', 'snap_name passed';
};

# ---------------------------------------------------------------------------
# 10. volume_clone
# ---------------------------------------------------------------------------

subtest 'volume_clone sends correct params' => sub {
    my ($client, $ua) = make_client(
        storageVolumeClone => { obj => { id => 'clone-uuid', iqn => 'iqn.clone' } },
    );

    $client->volume_clone('template-base-100-disk-0', 'vm-102-disk-0');

    my $params = $ua->params_for('storageVolumeClone');
    is $params->{storageVolume}, 'template-base-100-disk-0', 'source vol passed';
    is $params->{cloneName},     'vm-102-disk-0',            'clone name passed';
};

# ---------------------------------------------------------------------------
# 11. volume_acl_enum / volume_acl_add / volume_acl_remove
# ---------------------------------------------------------------------------

subtest 'volume_acl_enum returns the ACLs for one volume' => sub {
    my $row = { id => 'acl-1', hostId => 'host-1', storageVolumeId => 'vol-1' };
    my ($client, $ua) = make_client(storageVolumeAclEnum => [$row]);
    is_deeply $client->volume_acl_enum('vm-100-disk-0'), [$row], 'ACL rows returned';
    is_deeply $ua->params_for('storageVolumeAclEnum'), { storageVolume => 'vm-100-disk-0' },
        'filter by volume only';

    ($client) = make_client(storageVolumeAclEnum => $row);
    is_deeply $client->volume_acl_enum('vol-1'), [$row], 'single row normalized';
};

subtest 'volume_acl_enum requires a volume and propagates API errors' => sub {
    my ($client, $ua) = make_client(storageVolumeAclEnum => { RestError => 'access denied' });
    eval { $client->volume_acl_enum() };
    like $@, qr/vol is required/, 'missing volume rejected';
    is $ua->request_count, 0, 'no unfiltered request';
    eval { $client->volume_acl_enum('vol-1') };
    like $@, qr/access denied/, 'API error propagated';
};

subtest 'volume_acl_add sends modType=0' => sub {
    my ($client, $ua) = make_client(
        storageVolumeAclAddRemoveEx => { status => 'ok' },
    );

    $client->volume_acl_add('vol-uuid', 'iqn.initiator');

    my $params = $ua->params_for('storageVolumeAclAddRemoveEx');
    is $params->{storageVolumeList}, 'vol-uuid',      'vol_id passed';
    is $params->{host},              'iqn.initiator', 'host_iqn passed';
    is $params->{modType},           0,               'modType=0 (add)';
};

subtest 'volume_acl_remove sends modType=1' => sub {
    my ($client, $ua) = make_client(
        storageVolumeAclAddRemoveEx => { status => 'ok' },
    );

    $client->volume_acl_remove('vol-uuid', 'host-uuid');

    my $params = $ua->params_for('storageVolumeAclAddRemoveEx');
    is $params->{modType}, 1, 'modType=1 (remove)';
};

# ---------------------------------------------------------------------------
# 12. session_enum
# ---------------------------------------------------------------------------

subtest 'session_enum returns session list' => sub {
    my @sessions = (
        { id => 's1', initiatorIQN => 'iqn.host1' },
    );
    my ($client, $ua) = make_client(sessionEnum => \@sessions);

    my $result = $client->session_enum('vm-100-disk-0');
    is scalar @$result, 1, 'one session returned';
    is $result->[0]{id}, 's1', 'session id';
};

subtest 'wait_for_session_gone returns 1 when sessions list is empty' => sub {
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        sessionEnum => [],   # already empty
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x',
        _ua  => $ua, _sleep => sub { },
    );
    is $client->wait_for_session_gone('vm-100-disk-0', 5), 1, 'returns 1 immediately';
};

subtest 'wait_for_session_gone returns 0 on timeout' => sub {
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        sessionEnum => [ { id => 'session-uuid', initiatorIqn => 'iqn.foo' } ],
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x',
        _ua  => $ua, _sleep => sub { },
    );
    is $client->wait_for_session_gone('vm-100-disk-0', 2), 0, 'returns 0 after timeout';
};

# Regression guard: QuantaStor's session view is refreshed by CSessionManager on
# a cycle with a hardcoded 180s floor, so a default shorter than that made
# rollback/create_base fail deterministically. Assert the property (outlasts the
# cycle), not the literal constant.
subtest 'wait_for_session_gone default budget outlasts the 180s QS cycle' => sub {
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        sessionEnum => [ { id => 'session-uuid', initiatorIqn => 'iqn.foo' } ],
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x',
        _ua  => $ua, _sleep => sub { },
    );
    my @delays;
    my $now = 0;
    $client->{_time}  = sub { $now };
    $client->{_sleep} = sub { push @delays, $_[0]; $now += $_[0] };
    is $client->wait_for_session_gone('vm-100-disk-0'), 0, 'times out when never idle';
    is_deeply [@delays[0 .. 5]], [1, 1, 2, 2, 3, 5], 'polls quickly then backs off';
    cmp_ok $now, '>', 180, 'waits past the purge cycle';
    cmp_ok $ua->request_count, '<', 60, 'limits polling during slow session cleanup';
};

subtest 'wait_for_session_gone times out on persistent sessionEnum errors' => sub {
    # A failed poll cannot confirm logout.
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        sessionEnum => { RestError => 'Transient backend error' },
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x',
        _ua  => $ua, _sleep => sub { },
    );
    is $client->wait_for_session_gone('vm-100-disk-0', 2), 0,
        'transient errors do not crash the wait';
};

subtest 'session timeout reports only the last poll failure' => sub {
    my $busy = [ { id => 'busy' } ];
    my $error = { RestError => 'Session lookup failed [err=189]' };
    my ($client, undef, $log) = sequence_client('sessionEnum', $busy, $error);
    my $poll_error;
    is $client->wait_for_session_gone('uuid', 2, \$poll_error, 'vol'), 0, 'outage after seeing sessions';
    like $log->[-1], qr/\bvol\b.*uuid.*err=189.*\z/, 'single-line warning identifies name and UUID';
    like $poll_error, qr/err=189/, 'the earlier session does not hide the API error';

    my ($recovered, undef, $warn) = sequence_client('sessionEnum', $error, $busy);
    is $recovered->wait_for_session_gone('vol', 2, \$poll_error), 0, 'still busy after recovery';
    is $poll_error, undef, 'no stale error returned';
    unlike $warn->[-1], qr/err=189/, 'no stale error logged';
};

subtest 'session waits propagate task interrupts and lock alarms' => sub {
    require HTTP::Response;
    for my $error ('received interrupt', 'interrupted by signal',
                   "'storage-x'-locked command timed out - aborting") {
        for my $wrapped (0, 1) {
            my ($client, $ua) = make_client(sessionEnum => sub {
                die "$error\n" unless $wrapped;
                return HTTP::Response->new(500, $error, ['Client-Warning' => 'Internal response']);
            });
            $client->{_sleep} = sub {};
            eval { $client->wait_for_session_gone('vol', 2) };
            is $@, "$error\n", "propagates $error (LWP wrapped: $wrapped)";
            is $ua->request_count, 1, 'no further poll';
        }
    }
};

subtest 'appliance interrupt text is not a PVE task abort' => sub {
    require HTTP::Response;
    my ($wait, $calls) = sequence_client('sessionEnum', HTTP::Response->new(500, 'interrupted by signal'), []);
    is eval { $wait->wait_for_session_gone('vol', 2) }, 1, 'polls past an appliance 500' or diag $@;
    is $$calls, 2, 'confirmed logout on the next poll';

    my $gateway = HTTP::Response->new(503, 'Unavailable', [], '{"RestError":"HTTP 500 interrupted by signal"}');
    my $ok = HTTP::Response->new(200, 'OK', ['X-Died' => 'received interrupt'], '{"id":"p"}');
    my ($read, $count) = sequence_client('storagePoolGet', $gateway, $ok);
    is eval { $read->pool_get('p')->{id} }, 'p', 'retries 503 and ignores an unpaired X-Died' or diag $@;
    is $$count, 2, 'retried the read once';
};

subtest 'wait_for_session_gone checks for logout during the last backoff' => sub {
    my $now = 0;
    my ($client) = make_client(sessionEnum => sub {
        return [{ id => 'busy' }] if $now < 13;
        $now += 0.5;
        return [];
    });
    $client->{_time}  = sub { $now };
    $client->{_sleep} = sub { $now += $_[0] };
    is $client->wait_for_session_gone('vol', 13), 1, 'accepts logout during the clamped sleep';
    is $now, 13.5, 'last poll starts at the deadline and completes after it';

    $now = 0;
    $client->{_sleep} = sub { $now += $_[0]; $now += 0.002 if $now == 14 };
    is $client->wait_for_session_gone('vol', 14.001), 1, 'checks logout after an unclamped sleep overruns';

    $now = 0;
    $client->{_sleep} = sub { $now += $_[0] };
    $client->{_time} = sub {
        my $read = $now;
        $now += 0.002 if $now == 14;  # cross the deadline just after waking
        return $read;
    };
    is $client->wait_for_session_gone('vol', 14.001), 1, 'polls even if the clock ticks just after waking';
};

subtest 'wait_for_session_gone counts API time against the deadline' => sub {
    my $now = 0;
    my @starts;
    my ($client, $ua) = make_client(sessionEnum => sub {
        push @starts, $now;
        $now += 1.5;
        return [ { id => 'busy' } ];
    });
    $client->{_time}  = sub { $now };
    $client->{_sleep} = sub { $now += $_[0] };
    is $client->wait_for_session_gone('vol', 2), 0, 'busy at deadline';
    is_deeply \@starts, [0, 2], 'sleep limited to remaining budget, then exactly one final poll';

    ($client, $ua) = make_client(sessionEnum => sub { $now += 2.1; return [] });
    $client->{_time} = sub { $now };
    is $client->wait_for_session_gone('vol', 2), 1, 'accepts an empty poll completed just past the deadline';

    ($client, $ua) = make_client(sessionEnum => { _http_error => '503 Unavailable' });
    $client->{_time}  = sub { $now };
    $client->{_sleep} = sub { $now += $_[0] };
    is $client->wait_for_session_gone('vol', 2), 0, 'outage times out';
    is $ua->request_count, 3, 'one attempt per poll including the final poll';
};

subtest 'wait_for_session_gone retries failover misses but not authentication errors' => sub {
    my $miss = { RestError => 'Volume could not be found. [err=5]' };
    my ($client, $calls) = sequence_client('sessionEnum', $miss, [ { id => 'busy' } ], []);
    is eval { $client->wait_for_session_gone('vol', 5) }, 1, 'recovers after failover' or diag $@;
    is $$calls, 3, 'waits for confirmed empty sessions';

    ($client, $calls) = sequence_client('sessionEnum', ($miss) x 4);
    is eval { $client->wait_for_session_gone('vol', 3) }, 0, 'persistent misses time out' or diag $@;
    is $$calls, 3, 'retry budget respected';

    ($client, $calls) = sequence_client('sessionEnum', { RestError =>
        'Authentication check failed, please verify username and password were entered correctly. [err=26]' }, []);
    eval { $client->wait_for_session_gone('vol', 5) };
    like $@, qr/err=26/, 'auth failure propagates';
    is $$calls, 1, 'no retry';
};

subtest 'wait_for_session_gone requires a volume name or UUID' => sub {
    my ($client) = make_client();
    eval { $client->wait_for_session_gone('') };
    like $@, qr/volume name or UUID.*required/i, 'rejects an empty identifier';
    eval { $client->session_enum('') };
    like $@, qr/volume name or UUID.*required/i, 'session_enum requires the same identifier';
};

subtest 'session_enum returns empty arrayref when no sessions' => sub {
    my ($client) = make_client(sessionEnum => []);
    my $result = $client->session_enum('vm-100-disk-0');
    is ref $result, 'ARRAY', 'returns arrayref';
    is scalar @$result, 0,   'empty arrayref';
};

subtest 'session_enum propagates err=5; only the session wait retries it' => sub {
    my $error = 'WebFault(Server raised fault: _fault_Specified StorageVolume object vol '
              . 'could not be found. [err=5]_/fault_)';
    my ($client, $calls) = sequence_client('sessionEnum', { RestError => $error });
    eval { $client->session_enum('vol') };
    like $@, qr/\Q$error\E/, 'propagates the appliance lookup error';
    is $$calls, 1, 'one lookup';

    # Synthetic wording catches a return of the old /no sessions/i error shortcut.
    my $miss = { RestError => 'No sessions found [err=5]' };
    ($client, $calls) = sequence_client('sessionEnum', $miss);
    eval { $client->session_enum('vol') };
    like $@, qr/err=5/, 'a lookup error is not an empty session list';
    is $$calls, 1, 'no retry in session_enum';

    ($client, $calls) = sequence_client('sessionEnum', $miss, []);
    is eval { $client->wait_for_session_gone('vol', 5) }, 1, 'wait confirms logout' or diag $@;
    is $$calls, 2, 'wait polls again after err=5';
};

subtest 'wait_for_session_gone caps each poll to the time left, with a floor' => sub {
    require HTTP::Response;
    my $now = 0;
    my @timeouts;
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'qs', username => 'u', password => 'p', timeout => 10,
        _time => sub { $now }, _sleep => sub { $now += $_[0] },
    );
    no warnings 'redefine';
    local *LWP::UserAgent::get = sub {
        push @timeouts, $_[0]->timeout;
        $now += 4;
        return HTTP::Response->new(503, 'Unavailable');
    };
    is $client->wait_for_session_gone('vol', 12), 0, 'outage times out';
    is_deeply \@timeouts, [10, 7, 5], 'configured timeout, then time left, then the floor';
    is $client->_ua->timeout, 10, 'timeout restored after a failed poll';
    is $client->wait_for_session_gone('vol', 2), 0, 'short wait times out';
    is $timeouts[-1], 2, 'the floor cannot exceed the entire wait';
};

# ---------------------------------------------------------------------------
# 13. host_get
# ---------------------------------------------------------------------------

subtest 'host_get returns host when found' => sub {
    my $host = { id => 'host-uuid', name => 'pve-node1', iqn => 'iqn.pve' };
    my ($client, $ua) = make_client(hostGet => $host);

    my $result = $client->host_get('iqn.pve');
    is $result->{id},   'host-uuid', 'host id';
    is $result->{name}, 'pve-node1', 'host name';
};

subtest 'host_get returns undef when host not found' => sub {
    my ($client) = make_client(
        hostGet => { RestError => 'Failed to locate host with IQN iqn.x' },
    );
    my $result = $client->host_get('iqn.x');
    is $result, undef, 'returns undef for missing host';
};

subtest 'host_get propagates non-NotFound errors' => sub {
    my ($client) = make_client(
        hostGet => { RestError => 'Authentication failure' },
    );
    eval { $client->host_get('iqn.x') };
    like $@, qr/Authentication failure/, 'non-404 error propagated';
};

# ---------------------------------------------------------------------------
# 14. host_add
# ---------------------------------------------------------------------------

subtest 'host_add sends correct params' => sub {
    my ($client, $ua) = make_client(
        hostAdd => { obj => { id => 'new-host-uuid' } },
    );

    $client->host_add('pve-node1', 'iqn.pve.node1');

    my $params = $ua->params_for('hostAdd');
    is $params->{hostname}, 'pve-node1',    'hostname passed';
    is $params->{iqn},      'iqn.pve.node1', 'iqn passed';
    like $params->{description}, qr/Proxmox/, 'description set';
};

# ---------------------------------------------------------------------------
# 15. ensure_host_registered
# ---------------------------------------------------------------------------

subtest 'ensure_host_registered returns existing host id' => sub {
    my ($client) = make_client(
        hostGet => { id => 'existing-uuid', name => 'pve-node1' },
    );

    my $id = $client->ensure_host_registered('pve-node1', 'iqn.pve');
    is $id, 'existing-uuid', 'returns existing host id without calling hostAdd';
};

subtest 'ensure_host_registered creates new host when not found' => sub {
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        hostGet => { RestError => 'Failed to locate host with IQN iqn.new' },
        hostAdd => { obj => { id => 'created-uuid' } },
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x', _ua => $ua,
    );

    my $id = $client->ensure_host_registered('pve-node1', 'iqn.new');
    is $id, 'created-uuid', 'returns newly created host id';
    ok $ua->was_called('hostAdd'), 'hostAdd was called';
};

subtest 'an app token credential is passed through Basic auth untouched' => sub {
    # QuantaStor app tokens authenticate as Basic with username = appKey and
    # password = "QSAPPTKN:<token>". The colon inside the password must survive
    # the user:pass join, so the server can split on the FIRST colon.
    use MIME::Base64 qw(decode_base64);
    my $tok = PVE::Storage::QuantaStor::APIClient->new(
        host => 'x', username => 'c538eb34-app-key', password => 'QSAPPTKN:0123abcd',
    );
    my $hdr = $tok->_ua->default_header('Authorization') // '';
    like $hdr, qr/^Basic \S+$/, 'Basic scheme';
    (my $b64 = $hdr) =~ s/^Basic //;
    is decode_base64($b64), 'c538eb34-app-key:QSAPPTKN:0123abcd',
        'appKey and prefixed token joined verbatim (server splits on the first colon)';
};

subtest 'default HTTP timeout outlasts slow QuantaStor calls' => sub {
    my $client = PVE::Storage::QuantaStor::APIClient->new(host => 'x', username => 'u', password => 'p');
    is $client->_ua->timeout, 120, '120 s by default';
    my $short = PVE::Storage::QuantaStor::APIClient->new(host => 'x', username => 'u', password => 'p', timeout => 5);
    is $short->_ua->timeout, 5, 'caller can still override';
};

subtest 'ensure_host_registered adds missing extra initiators to the host' => sub {
    # FC hosts carry one WWPN per HBA port; the primary registers the host, the
    # rest join it via hostInitiatorAdd unless QuantaStor already knows them.
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        hostGet => sub {
            my ($p) = @_;
            return { id => 'host-uuid', name => 'pve-node1' } if $p->{host} eq '21000024ff0a0b0c';
            return { id => 'host-uuid', name => 'pve-node1' } if $p->{host} eq '21000024ff0a0b0e';  # already attached
            return { RestError => 'Failed to locate host with IQN' };
        },
        hostInitiatorAdd => { obj => { id => 'host-uuid' } },
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x', _ua => $ua,
    );

    my $id = $client->ensure_host_registered('pve-node1', '21000024ff0a0b0c',
        extra_initiators => ['21000024ff0a0b0d', '21000024ff0a0b0e']);
    is $id, 'host-uuid', 'existing host id returned';
    ok !$ua->was_called('hostAdd'), 'host not re-created';
    my @adds = grep { m{/qstorapi/hostInitiatorAdd\?} } @{ $ua->requests_made };
    is scalar @adds, 1, 'exactly one initiator added';
    like $adds[0], qr/host=host-uuid/,        'added to the host by id';
    like $adds[0], qr/iqn=21000024ff0a0b0d/,  'the unknown WWPN, not the known one';
};

subtest 'host_initiator_add sends host and iqn' => sub {
    my ($client, $ua) = make_client(hostInitiatorAdd => { obj => { id => 'h' } });
    $client->host_initiator_add('host-uuid', '21000024ff0a0b0d');
    my $params = $ua->params_for('hostInitiatorAdd');
    is $params->{host}, 'host-uuid',        'host param';
    is $params->{iqn},  '21000024ff0a0b0d', 'iqn param carries the WWPN';
};

# ---------------------------------------------------------------------------
# 16. Logger injection
# ---------------------------------------------------------------------------

subtest 'logger is called with level and message' => sub {
    my @log_entries;
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        storagePoolGet => { id => 'p', size => 100, freeSpace => 50 },
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host     => '10.0.0.1',
        username => 'admin',
        password => 'x',
        _ua      => $ua,
        logger   => sub { push @log_entries, [@_] },
    );

    $client->pool_get('p');
    ok scalar @log_entries > 0, 'logger was called';
    is $log_entries[0][0], 'debug', 'first arg is level';
    like $log_entries[0][1], qr/storagePoolGet/, 'second arg contains method name';
};

# ---------------------------------------------------------------------------
# Transient REST and transport failures
# ---------------------------------------------------------------------------

my $TNF = 'TypeNotFound(Type not found: ipAddress)';

# Client whose method replies come from @replies in turn; records warnings and sleeps.
sub sequence_client {
    my ($method, @replies) = @_;
    my (@warn, @slept);
    my $calls = 0;
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        $method => sub { $calls++; return shift(@replies) // { id => 'x' } },
    });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'secret', _ua => $ua,
        logger => sub { push @warn, $_[1] if $_[0] eq 'warning' },
        _sleep => sub { push @slept, $_[0] },
    );
    return ($client, \$calls, \@warn, \@slept);
}

subtest 'a read retries through transient TypeNotFound' => sub {
    my ($client, $calls, $warn, $slept) = sequence_client('storageVolumeEnum',
        { RestError => $TNF }, { RestError => $TNF }, [ { id => 'v1' } ]);
    my $vols = $client->volume_enum();
    is $$calls, 3, 'called three times';
    is $vols->[0]{id}, 'v1', 'returned the data from the successful call';
    is scalar @$warn, 2, 'one warning per retry';
    like $warn->[0], qr/storageVolumeEnum.*TypeNotFound.*attempt 1\/3/, 'warning names the call';
    is_deeply $slept, [1, 1], 'short pause between attempts';
};

subtest 'a read gives up after three TypeNotFound failures' => sub {
    my ($client, $calls) = sequence_client('storagePoolGet', ({ RestError => $TNF }) x 3);
    eval { $client->pool_get('pool-1') };
    like $@, qr/TypeNotFound/, 'original error propagated';
    is $$calls, 3, 'three attempts';
};

subtest 'a write is never retried on TypeNotFound' => sub {
    my ($client, $calls, $warn) = sequence_client('storageVolumeCreate', { RestError => $TNF });
    eval { $client->volume_create('vm-100-disk-0', 1024, 'pool-1') };
    like $@, qr/TypeNotFound/, 'error propagated';
    is $$calls, 1, 'one attempt';
    is scalar @$warn, 0, 'no retry warning';
};

subtest 'a read is not retried on other errors' => sub {
    my ($client, $calls) = sequence_client('storageVolumeGet', { RestError => 'Volume not found' });
    eval { $client->volume_get('nope') };
    like $@, qr/Volume not found/, 'error propagated';
    is $$calls, 1, 'one attempt';
};

subtest 'read retries share one HTTP timeout including backoff' => sub {
    my $now = 0;
    my @timeouts;
    require HTTP::Response;
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'qs', username => 'u', password => 'p', timeout => 3,
        _time => sub { $now }, _sleep => sub { $now += $_[0] },
    );
    no warnings 'redefine';
    local *LWP::UserAgent::get = sub {
        push @timeouts, $_[0]->timeout;
        $now += @timeouts == 1 ? 0.5 : 1.5;
        return HTTP::Response->new(503, 'Unavailable');
    };
    eval { $client->pool_get('pool') };
    like $@, qr/503 Unavailable/, 'last error propagates at deadline';
    is_deeply \@timeouts, [3, 1.5], 'retry gets remaining time only, no attempt at deadline';
    is $now, 3, 'no backoff after expiry';
    is $client->_ua->timeout, 3, 'next operation retains its full timeout';

    @timeouts = ();
    $client->_ua->timeout(6);
    $client->{_sleep} = sub { $now -= 10 };
    eval { $client->pool_get('pool') };
    is_deeply \@timeouts, [3, 3, 3], 'a clock step back cannot exceed the configured timeout';
    is $client->_ua->timeout, 6, 'custom UA timeout restored';
};

subtest 'task cancellation during response decoding stops read retries' => sub {
    require HTTP::Response;
    local $SIG{TERM} = sub { die "received interrupt\n" };
    no warnings 'redefine';
    # Patch the loaded decoder's method in the same preference order as APIClient.
    my $json_decode = $JSON::XS::{decode} // $Cpanel::JSON::XS::{decode} // $JSON::PP::{decode};
    for my $case (
        [503, \*PVE::Storage::QuantaStor::APIClient::_decode_bounded],
        [503, $json_decode],
        [200, $json_decode],
    ) {
        my ($code, $decoder) = @$case;
        my $response = HTTP::Response->new($code, undef, [], '{}');
        my ($client, $calls) = sequence_client('storagePoolGet', $response, { id => 'p' });
        my $original = *$decoder{CODE};
        local *$decoder = sub { kill 'TERM', $$ if $$calls == 1; goto &$original };
        eval { $client->pool_get('p') };
        is $@, "received interrupt\n", "HTTP $code abort in " . *$decoder{NAME} . ' propagated';
        is $$calls, 1, 'no retry after cancellation';
    }
};

subtest 'an unlimited UA is capped and restored on retry success and poll cancellation' => sub {
    require HTTP::Response;
    my $ua = LWP::UserAgent->new(timeout => 0);
    my $now = 0;
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'qs', username => 'u', password => 'p', _ua => $ua, timeout => 10,
        _time => sub { $now }, _sleep => sub { $now += $_[0] },
    );
    my @timeouts;
    no warnings 'redefine';
    local *LWP::UserAgent::get = sub {
        push @timeouts, $_[0]->timeout;
        return HTTP::Response->new(503, 'Unavailable') if @timeouts == 1;
        return HTTP::Response->new(200, 'OK', [], '{"id":"p"}') if @timeouts == 2;
        die "received interrupt\n";
    };
    is $client->pool_get('p')->{id}, 'p', 'second attempt succeeded';
    is $ua->timeout, 0, 'restored after success';
    eval { $client->wait_for_session_gone('vol', 2) };
    is $@, "received interrupt\n", 'poll cancelled';
    is $ua->timeout, 0, 'restored before rethrow';
    is_deeply \@timeouts, [10, 9, 2], 'each request has a finite timeout';
};

subtest 'pool_get fails on the first unreachable host error' => sub {
    require Errno;
    my ($now, $calls) = (0, 0);
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'qs', username => 'u', password => 'p',
        _time => sub { $now }, _sleep => sub { $now += $_[0] },
    );
    no warnings 'redefine';
    local *LWP::Protocol::https::_new_socket = sub {
        $calls++;
        $now += $_[3];
        $! = Errno::EHOSTUNREACH();
        die "Can't connect to qs:8153 (No route to host)\n";
    };
    eval { $client->pool_get('pool') };
    like $@, qr/No route to host/, 'connection error propagates';
    is $calls, 1, 'no retry on EHOSTUNREACH';
};

subtest 'a write can reconnect before dispatch, within the original timeout' => sub {
    my $now = 0;
    my @limits;
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'qs', username => 'u', password => 'p', timeout => 8,
        _time => sub { $now }, _sleep => sub { $now += $_[0] },
    );
    no warnings 'redefine';
    local *LWP::Protocol::https::_new_socket = sub {
        push @limits, $_[3];
        $now += $_[3];
        die "Can't connect to qs:8153 (Connection timed out)\n";
    };
    eval { $client->volume_delete('v') };
    like $@, qr/Connection timed out/, 'last connect failure propagates';
    is_deeply \@limits, [5, 3], 'fresh connect uses only the remaining budget';
};

subtest 'TLS stalls exhaust the connect budget before dispatch' => sub {
    require Errno;
    my $now = 0;
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => 'fd00::1', username => 'u', password => 'p', timeout => 8, _time => sub { $now },
    );
    no warnings 'redefine';
    for my $want (IO::Socket::SSL::SSL_WANT_READ(), IO::Socket::SSL::SSL_WANT_WRITE()) {
        my ($calls, $retry);
        local *LWP::Protocol::https::_new_socket = sub {
            $calls++;
            $now += $_[3];
            $IO::Socket::SSL::SSL_ERROR = $want;
            $! = Errno::EAGAIN();
            die "Can't connect to [fd00::1]:8153 (Resource temporarily unavailable)\n";
        };
        eval { $client->volume_acl_add('v', 'host', \$retry) };
        like $@, qr/\[fd00::1\]:8153 \(TLS handshake timed out\)/, 'IPv6 stall reported';
        is $calls, 2, 'retried only within the deadline';
        ok $retry, 'unsent ACL add can be retried';
    }
};

subtest 'cancellation setting TCP_USER_TIMEOUT stops dispatch' => sub {
    plan skip_all => 'Linux TCP_USER_TIMEOUT' unless $^O eq 'linux';
    require IO::Socket::INET;
    my ($client) = make_client();
    delete $client->{_ua};
    no warnings 'redefine';
    local *LWP::Protocol::https::_new_socket = sub { IO::Socket::INET->new };
    local *IO::Socket::setsockopt = sub { die "received interrupt\n" };
    eval { $client->volume_delete('vol') };
    is $@, "received interrupt\n", 'socket setup rethrows cancellation';
};

subtest 'slow TLS and slow write reply both outlive the TCP connect cap' => sub {
    require IO::Socket::INET;
    require IO::Socket::SSL::Utils;
    require POSIX;
    my $server = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1)
        or plan skip_all => "loopback unavailable: $!";
    my $port = $server->sockport;
    my $pid = fork;
    plan skip_all => "fork unavailable: $!" unless defined $pid;
    if (!$pid) {
        alarm 12;
        my $peer = $server->accept or POSIX::_exit(1);
        close $server;
        my ($cert, $key) = IO::Socket::SSL::Utils::CERT_create();
        Time::HiRes::sleep(0.6);
        IO::Socket::SSL->start_SSL($peer, SSL_server => 1, SSL_cert => $cert, SSL_key => $key)
            or POSIX::_exit(2);
        local $/ = "\r\n\r\n";
        my $request = <$peer> // '';
        POSIX::_exit(3) unless $request =~ m{^GET /qstorapi/storageVolumeDelete\?};
        Time::HiRes::sleep(0.6);
        print $peer "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        close $peer;
        POSIX::_exit(0);
    }
    close $server;
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '127.0.0.1', port => $port, username => 'u', password => 'p', timeout => 10,
    );
    # Scale down only the TCP timeout passed to LWP, not the caller's budget.
    my $connect = LWP::Protocol::https->can('_new_socket');
    my $calls = 0;
    no warnings 'redefine';
    local *LWP::Protocol::https::_new_socket = sub { $calls++; $connect->(@_[0..2], 0.25) };
    ok eval { $client->volume_delete('vol'); 1 }, 'received the delayed write reply' or diag $@;
    waitpid($pid, 0);
    is $?, 0, 'server received the delete';
    is $calls, 1, 'one connection, no replay';
};

subtest 'only reads reuse pooled connections' => sub {
    require HTTP::Response;
    my ($client) = make_client();
    delete $client->{_ua};
    my $ua = $client->_ua;
    my @reused;
    no warnings 'redefine';
    local *LWP::UserAgent::get = sub {
        my ($agent) = @_;
        my $pool = $agent->conn_cache;
        push @reused, ($pool && $pool->withdraw('https', 'test')) ? 1 : 0;
        $pool->deposit('https', 'test', 'socket') if $pool;
        return HTTP::Response->new(200, 'OK', [], '{}');
    };
    $client->pool_get('a');
    $client->pool_get('a');
    $client->volume_delete('v');
    is_deeply \@reused, [0, 1, 0], 'fresh connection for a write even on a warm client';
    local $client->{_ua_pid} = $$ + 1;
    isnt $client->_ua, $ua, 'inherited UA discarded';
};

subtest 'only Get and Enum retry transient HTTP failures' => sub {
    require HTTP::Response;
    my $internal = ['Client-Warning' => 'Internal response'];
    for my $status ('502 Bad Gateway', '503 Service Unavailable', '504 Gateway Timeout',
                    "500 Can't connect to qs:8153 (Connection refused)",
                    '500 read failed: Connection reset by peer',
                    '500 Status read failed: Connection reset by peer',
                    '500 Header read failed: Connection reset by peer',
                    '500 Status read failed: Connection timed out',
                    '500 Status read failed: No route to host',
                    '500 write failed: Broken pipe', '500 unexpected EOF',
                    '500 Server closed connection without sending any data back') {
        my ($code, $reason) = split / /, $status, 2;
        my $failure = HTTP::Response->new($code, $reason, $code == 500 ? $internal : []);
        my ($get) = sequence_client('storageVolumeGet', $failure, { id => 'v' });
        is eval { $get->volume_get('v')->{id} }, 'v', "Get recovers from $status" or diag $@;
        my ($enum) = sequence_client('storageVolumeEnum', $failure, [ { id => 'v' } ]);
        is eval { $enum->volume_enum()->[0]{id} }, 'v', "Enum recovers from $status" or diag $@;

        my ($delete, $calls) = sequence_client('storageVolumeDelete', $failure, {});
        eval { $delete->volume_delete('v') };
        like $@, qr/\Q$status\E/, 'delete error propagates';
        is $$calls, 1, 'never replay a possibly successful delete';
    }
    for my $failure (
        HTTP::Response->new(500, 'read timeout', $internal),
        HTTP::Response->new(500, 'Connection reset by peer'),
        HTTP::Response->new(500, 'Internal Server Error', [], '{"RestError":"Connection reset by peer"}'),
        map { HTTP::Response->new(500, "Can't connect to qs:8153 ($_)", $internal) }
            ('Connection timed out', 'Bad hostname', 'Name or service not known', 'certificate verify failed')
    ) {
        my ($get, $calls) = sequence_client('storagePoolGet', $failure);
        eval { $get->pool_get('pool') };
        my $status = $failure->status_line;
        like $@, qr/\Q$status\E/, 'error propagates';
        is $$calls, 1, "no retry on $status";
    }
    my ($client, $calls) = sequence_client('storagePoolGet', ({ _http_error => '503 Unavailable' }) x 3);
    eval { $client->pool_get('pool') };
    like $@, qr/503 Unavailable/, 'persistent outage propagates';
    is $$calls, 3, 'bounded retries';
};

subtest 'real LWP retries fresh and pooled Get resets, including interrupted bodies' => sub {
    require IO::Socket::INET;
    require POSIX;
    my $server = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 2)
        or plan skip_all => "loopback unavailable: $!";
    my $port = $server->sockport;
    my $pid = fork;
    plan skip_all => "fork unavailable: $!" unless defined $pid;
    if (!$pid) {
        alarm 5;
        local $/ = "\r\n\r\n";
        my $ok = "HTTP/1.0 200 OK\r\n\r\n" . '{"id":"recovered"}';
        my $warm = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n" . '{"id":"warm"}';
        # Each reset is followed by a complete response to the retry.
        for my $reply (
            '', $warm, $ok,
            "HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n{", $ok,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n", $ok,
        ) {
            my $peer = $server->accept or POSIX::_exit(1);
            my $request = <$peer>;
            POSIX::_exit(2) unless $request =~ m{^GET /qstorapi/storagePoolGet};
            print $peer $reply;
            if ($reply eq $warm) {
                $request = <$peer>;
                POSIX::_exit(4) unless $request && $request =~ m{^GET /qstorapi/storagePoolGet};
            }
            if ($reply ne $ok) {
                setsockopt($peer, Socket::SOL_SOCKET(), Socket::SO_LINGER(), pack('ii', 1, 0))
                    or POSIX::_exit(3);
            }
            close $peer;
        }
        POSIX::_exit(0);
    }
    close $server;
    # Use plain HTTP only on the test UA so the loopback fixture needs no certificate.
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '127.0.0.1', port => $port, username => 'u', password => 'p',
        timeout => 3, _sleep => sub {},
    );
    no warnings qw(once redefine);
    local *LWP::Protocol::https::socket_class = sub { 'LWP::Protocol::http::Socket' };
    my $first_timeout;
    local *LWP::Protocol::https::_get_sock_info = sub {
        $first_timeout //= $_[2]->getsockopt(Socket::IPPROTO_TCP(), 18) if $^O eq 'linux';
    };
    my @aborted;
    $client->_ua->add_handler(response_done => sub {
        push @aborted, $_[0] if $_[0]->is_success && $_[0]->header('Client-Aborted');
        return;
    });
    is eval { $client->pool_get('pool')->{id} }, 'warm', 'first Get recovers from a fresh socket reset' or diag $@;
    SKIP: {
        skip 'Linux TCP_USER_TIMEOUT', 1 unless $^O eq 'linux';
        is $first_timeout, 5000, 'TCP write timeout set before the first response is cached';
    }
    for my $phase ('pooled status line', 'fixed-length body', 'chunked body') {
        is eval { $client->pool_get('pool')->{id} }, 'recovered', "retried reset during $phase" or diag $@;
    }
    waitpid($pid, 0);
    is $?, 0, 'loopback server handled all attempts';
    is scalar @aborted, 2, 'both body resets reached LWP with a successful status';
    my ($delete, $calls) = sequence_client('storageVolumeDelete', $aborted[0], {});
    eval { $delete->volume_delete('v') };
    like $@, qr/Client-Aborted/, 'a body reset on delete propagates';
    is $$calls, 1, 'never replay a possibly successful delete';
};

subtest 'real LWP preserves task cancellation before headers and mid-body' => sub {
    require IO::Socket::INET;
    require POSIX;
    require Time::HiRes;
    my $server = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 2)
        or plan skip_all => "loopback unavailable: $!";
    my $port = $server->sockport;
    my $parent = $$;
    my $pid = fork;
    plan skip_all => "fork unavailable: $!" unless defined $pid;
    if (!$pid) {
        alarm 6;
        local $/ = "\r\n\r\n";
        for my $method (qw(sessionEnum storageVolumeDelete)) {
            my $peer = $server->accept or POSIX::_exit(1);
            my $request = <$peer>;
            POSIX::_exit(2) unless $request =~ m{^GET /qstorapi/$method\?};
            if ($method eq 'sessionEnum') {
                kill 'ALRM', $parent;  # request received, no response yet
            } else {
                print $peer "HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n{";
            }
            <$peer>;  # stall until the interrupted client disconnects
        }
        POSIX::_exit(0);
    }
    close $server;
    my $ua = LWP::UserAgent->new(timeout => 2, env_proxy => 0);
    $ua->add_handler(request_prepare => sub { $_[0]->uri->scheme('http'); return });
    my @responses;
    $ua->add_handler(response_done => sub { push @responses, $_[0]; return });
    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host => '127.0.0.1', port => $port, username => 'u', password => 'p', _ua => $ua,
        _sleep => sub {},
    );
    local $SIG{ALRM} = sub { die "received interrupt\n" };
    eval { $client->wait_for_session_gone('vol', 2) };
    is $@, "received interrupt\n", 'session poll rethrows the original interrupt';
    # Arm the alarm only after LWP has received the partial body.
    $ua->add_handler(response_data => sub { Time::HiRes::alarm(0.05); return 1 });
    eval { $client->volume_delete('vol') };
    my $err = $@;
    Time::HiRes::alarm(0);
    waitpid($pid, 0);
    is $?, 0, 'loopback server handled both requests';
    is $err, "received interrupt\n", 'write rethrows the original interrupt';
    is scalar @responses, 2, 'neither request was retried' or return;
    is $responses[0]->code, 500, 'LWP synthesized a failure before the headers';
    is $responses[0]->header('Client-Warning'), 'Internal response', 'internal response';
    is $responses[1]->header('Client-Aborted'), 'die', 'LWP aborted the partial body';
    is $responses[1]->header('X-Died'), 'received interrupt', 'mid-body exception recorded';
};

subtest 'volume_get enforces cross-pool isolation and caches resolved pool UUID' => sub {
    PVE::Storage::QuantaStor::APIClient::_reset_caches();
    my $pool_a = '11111111-1111-1111-1111-111111111111';
    my $pool_b = '22222222-2222-2222-2222-222222222222';
    my $pool_calls = 0;
    my $ua = Test::QuantaStor::MockUA->new(responses => {
        storagePoolGet   => sub { $pool_calls++; return { id => $pool_a, name => 'pool-a' } },
        storageVolumeGet => sub {
            my ($params) = @_;
            return $params->{storageVolume} eq 'foreign-vol'
                ? { id => 'v-b', name => 'foreign-vol', storagePoolId => $pool_b }
                : { id => 'v-a', name => 'local-vol',   storagePoolId => $pool_a };
        },
    });

    my $now = 1000;
    for (1 .. 3) {
        my $c = PVE::Storage::QuantaStor::APIClient->new(
            host => '10.0.0.1', username => 'admin', password => 'x',
            pool_id => 'pool-a', _ua => $ua, _time => sub { $now },
        );
        is $c->volume_get('local-vol')->{id}, 'v-a', "call $_ returns same-pool volume";
    }
    is $pool_calls, 1, 'pool name resolved once and cached across fresh APIClient instances';

    my $c = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x',
        pool_id => 'pool-a', _ua => $ua, _time => sub { $now },
    );
    eval { $c->volume_get('foreign-vol') };
    like $@, qr/err=5/, 'rejects volume belonging to another pool';
    is $c->volume_get_or_undef('foreign-vol'), undef, 'volume_get_or_undef returns undef for foreign pool';

    $now += 301;
    is $c->volume_get('local-vol')->{id}, 'v-a', 'reused client re-resolves pool name after TTL expiry';
    is $pool_calls, 2, 'pool UUID TTL applies to reused APIClient instances too';

    $now -= 1;
    $c->volume_get('local-vol');
    is $pool_calls, 3, 'a negative cache age forces a fresh pool lookup';

    # Renamed/missing pool_id (storagePoolGet [err=5]) must propagate instead of
    # being swallowed as "volume not found" by volume_get_or_undef.
    my $missing_pool_ua = Test::QuantaStor::MockUA->new(responses => {
        storageVolumeGet => { id => 'v-a', name => 'local-vol', storagePoolId => $pool_a },
        storagePoolGet   => { RestError => 'Specified StoragePool object could not be found. [err=5]' },
    });
    my $mp = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x',
        pool_id => 'renamed-pool', _ua => $missing_pool_ua,
    );
    eval { $mp->volume_get_or_undef('local-vol') };
    like $@, qr/storagePoolGet/, 'pool-resolution [err=5] propagates instead of returning undef';

    PVE::Storage::QuantaStor::APIClient::_reset_caches();
};

subtest 'task cancellation takes precedence over host registration races' => sub {
    for my $stage (qw(hostAdd recheck)) {
        my $reads = 0;
        my ($client) = make_client(
            hostGet => sub {
                return { RestError => 'Failed to locate host' } unless $reads++;
                die "received interrupt\n" if $stage eq 'recheck';
                return { id => 'winner' };
            },
            hostAdd => sub { die $stage eq 'hostAdd' ? "received interrupt\n" : "already exists\n" },
        );
        eval { $client->ensure_host_registered('node-pve', 'iqn.test') };
        is $@, "received interrupt\n", "abort during $stage propagated";
        is $reads, $stage eq 'hostAdd' ? 1 : 2, 'no lookup after abort';
    }
};

subtest 'host registration race accepts only a compatible winner' => sub {
    my $winner = 'node-b-pve';
    my $registered;
    my $race_ua = Test::QuantaStor::MockUA->new(responses => {
        hostGet => sub { $registered // { RestError => 'Failed to locate host' } },
        hostAdd => sub {
            $registered = { id => 'host', name => $winner };
            return { RestError => 'already exists [err=9]' };
        },
    });
    my $rc = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => 'admin', password => 'x', _ua => $race_ua,
    );
    eval { $rc->ensure_host_registered('node-a-pve', 'iqn.2026:node-a') };
    like $@, qr/qs host-modify --host=node-b-pve --hostname=node-a-pve/, 'gives the rename command';
    $registered = undef;
    $winner = 'node-a-pve';
    is $rc->ensure_host_registered('node-a-pve', 'iqn.2026:node-a'), 'host', 'same-node race succeeds';
};

# ---------------------------------------------------------------------------
# Security hardening bounds (validation, UTF-8 encoding, streaming decompression)
# ---------------------------------------------------------------------------

subtest 'host and port validation blocks URL injection and brackets IPv6' => sub {
    for my $bad ('evil@host', '10.0.0.1/path', '10.0.0.1?x=1', "10.0.0.1\r\nX: y", 'bad host',
                 'qs.example.com..', 'qs:8153', 'fe80::1%eth0', '[::ffff:192.0.2.1]:8153',
                 '::ffff:192.0.2.1:8153', '[::ffff:192.0.2.1%eth0]', '::ffff:192.0.2.256') {
        eval { PVE::Storage::QuantaStor::APIClient->new(host => $bad, username => 'u', password => 'p') };
        like $@, qr/invalid api_host/, "rejects host '$bad'";
    }
    for my $bad_port (0, 65536, 'abc') {
        eval { PVE::Storage::QuantaStor::APIClient->new(host => '10.0.0.1', port => $bad_port, username => 'u', password => 'p') };
        like $@, qr/'port' must be an integer/, "rejects port '$bad_port'";
    }

    for my $host ('qs_host.lab', 'qs.example.com.', 'fd00::1', '[fd00::1]',
                  '[::ffff:192.0.2.1]', '::ffff:192.0.2.1', '[64:ff9b::10.0.0.1]') {
        my $ua = Test::QuantaStor::MockUA->new(responses => { storagePoolGet => { id => 'p1' } });
        my $c = PVE::Storage::QuantaStor::APIClient->new(
            host => $host, username => 'admin', password => 'x', _ua => $ua,
        );
        $c->pool_get('pool-1');
        my $expected = $host =~ /:/ && $host !~ /^\[/ ? "[$host]" : $host;
        like $ua->requests_made->[0], qr{^https://\Q$expected\E:8153/qstorapi/storagePoolGet\?},
            "correct request URL for '$host'";
    }
};

subtest 'LWP user agent enforces HTTPS-only and disables redirects' => sub {
    my $c  = PVE::Storage::QuantaStor::APIClient->new(host => '10.0.0.1', username => 'admin', password => 'secret');
    my $ua = $c->_ua;
    is $ua->max_redirect, 0, 'redirects disabled so Basic auth never leaks cross-origin';
    is_deeply $ua->protocols_allowed, ['https'], 'restricted to https scheme';
    is $ua->max_size, 256 * 1024 * 1024, 'default max_size cap applied';
};

subtest 'raw UTF-8 bytes and decoded characters encode identically without double-encoding' => sub {
    require Encode;
    my $raw_bytes = "pool-\xc3\xa9";
    my $decoded   = Encode::decode_utf8($raw_bytes);
    utf8::upgrade($decoded);

    my $u_raw = "u-\xc3\xa9";
    my $p_raw = "p-\xc3\xa9";
    my $u_dec = Encode::decode_utf8($u_raw); utf8::upgrade($u_dec);
    my $p_dec = Encode::decode_utf8($p_raw); utf8::upgrade($p_dec);

    my $ua1 = Test::QuantaStor::MockUA->new(responses => { storagePoolGet => { id => 'p1' } });
    my $ua2 = Test::QuantaStor::MockUA->new(responses => { storagePoolGet => { id => 'p1' } });
    my $c1  = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => $u_raw, password => $p_raw, _ua => $ua1,
    );
    my $c2  = PVE::Storage::QuantaStor::APIClient->new(
        host => '10.0.0.1', username => $u_dec, password => $p_dec, _ua => $ua2,
    );
    $c1->pool_get($raw_bytes);
    $c2->pool_get($decoded);
    is $c1->{_auth_header}, $c2->{_auth_header}, 'Basic auth matches for raw UTF-8 bytes vs decoded chars';
    like $ua1->requests_made->[0], qr/storagePool=pool-%C3%A9(?:\b|&|$)/, 'raw UTF-8 bytes are not double-encoded in query';
    is $ua1->requests_made->[0], $ua2->requests_made->[0], 'query URL matches for raw UTF-8 bytes vs decoded chars';
};

subtest 'streaming decompression enforces max_size against compact gzip bombs and Client-Aborted' => sub {
    require HTTP::Response;
    require IO::Compress::Gzip;
    my $raw = '{"id":"' . ('A' x 4096) . '"}';
    my $gz;
    IO::Compress::Gzip::gzip(\$raw => \$gz) or die "gzip failed";

    my $res = HTTP::Response->new(200, 'OK', ['Content-Encoding' => 'gzip'], $gz);
    eval { PVE::Storage::QuantaStor::APIClient::_decode_bounded($res, 512, 'storageVolumeEnum') };
    like $@, qr/exceeded max_size/, 'rejects gzip payload expanding past max_size';

    my $ok_body = PVE::Storage::QuantaStor::APIClient::_decode_bounded($res, 8192, 'storageVolumeEnum');
    is $ok_body, $raw, 'decodes valid gzip payload within max_size';

    $res->header('Content-Encoding' => " \tgzip ");
    is eval { PVE::Storage::QuantaStor::APIClient::_decode_bounded($res, 8192, 'storageVolumeEnum') },
        $raw, 'accepts optional whitespace around the content coding';

    $res->header('Content-Encoding' => 'gzip, gzip');
    eval { PVE::Storage::QuantaStor::APIClient::_decode_bounded($res, 8192, 'storageVolumeEnum') };
    like $@, qr/multiple content codings/, 'rejects stacked codings before inflating';

    $res->header('Content-Encoding' => 'gzip');
    $res->content($gz . $gz);
    eval { PVE::Storage::QuantaStor::APIClient::_decode_bounded($res, 16384, 'storageVolumeEnum') };
    like $@, qr/trailing data/, 'rejects concatenated gzip members';

    for my $case ([200, 'max_size'], [200, 'die'], [503, 'die']) {
        my ($code, $abort) = @$case;
        my $trunc = HTTP::Response->new($code, undef, ['Client-Aborted' => $abort], '{"partial":');
        $trunc->header('X-Died' => 'read timeout') if $abort eq 'die';
        my ($client, $calls) = sequence_client('storagePoolGet', $trunc);
        eval { $client->pool_get('pool-1') };
        like $@, qr/Client-Aborted: $abort/, 'rejects a truncated response';
        like $@, qr/read timeout/, 'includes the cause' if $abort eq 'die';
        is $$calls, 1, "no retry on HTTP $code aborted by $abort";
    }

    my $err500 = HTTP::Response->new(
        503, 'Service Unavailable', ['Content-Type' => 'application/json'],
        '{"RestError":"backend unavailable [err=500]"}',
    );
    my ($c) = sequence_client('storageVolumeGet', ($err500) x 3);
    eval { $c->volume_get_or_undef('vm-100-disk-0') };
    like $@, qr/err=500/, 'HTTP 503 with [err=500] propagates instead of matching err=5 not-found';
};

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

done_testing();
