package PVE::Storage::QuantaStor::APIClient;

use strict;
use warnings;
use Carp qw(croak confess);
use URI::Escape qw(uri_escape);
use MIME::Base64 qw(encode_base64);
use LWP::UserAgent;
use LWP::ConnCache;
use IO::Uncompress::AnyInflate ();
use Time::HiRes qw(time);
use JSON::PP ();

# Max HTTP response size (32 MiB default) to bound daemon memory on
# unexpected or oversized compressed responses.
my $DEFAULT_MAX_SIZE = 32 * 1024 * 1024;

# Prefer C/XS JSON decoder (shipped with Proxmox VE via libjson-xs-perl, ~130x
# faster than pure-Perl JSON::PP on multi-megabyte storageVolumeEnum payloads),
# falling back cleanly to core JSON::PP when XS is unavailable.
my $JSON_CODEC = eval { require JSON::XS;        JSON::XS->new->utf8 }
              // eval { require Cpanel::JSON::XS; Cpanel::JSON::XS->new->utf8 }
              // JSON::PP->new->utf8;

# Process-local HTTP/TLS connection cache pool, segregated by PID, endpoint,
# and TLS policy so keep-alive sockets are reused across plugin hook calls
# without sharing sockets across fork() or mixing verified/unverified TLS.
my %CONN_CACHES;

# Process-local pool name -> UUID cache (immutable on QuantaStor; 300s TTL).
my %POOL_UUID_CACHE;
my $POOL_UUID_TTL = 300;

sub _reset_caches {
    %CONN_CACHES     = ();
    %POOL_UUID_CACHE = ();
}

my $UUID_RE = qr/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

our $VERSION = '1.0.0';

=head1 NAME

PVE::Storage::QuantaStor::APIClient - REST API client for QuantaStor storage appliances

=head1 SYNOPSIS

    my $client = PVE::Storage::QuantaStor::APIClient->new(
        host     => '10.0.0.1',
        username => 'admin',
        password => 'secret',
    );

    my $pool = $client->pool_get('my-pool-uuid');
    my $vol  = $client->volume_create('vm-100-disk-0', 10240, 'pool-uuid');

=head1 DESCRIPTION

Encapsulates all HTTP communication with the QuantaStor REST API (port 8153).
Each instance holds a single LWP::UserAgent (lazy-initialised) so connection
overhead is paid once per plugin activation rather than once per API call.

All methods die on error — callers should wrap in eval{} where partial failure
is acceptable.

=cut

# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------

sub new {
    my ($class, %args) = @_;

    croak "APIClient: 'host' is required"     unless $args{host};
    croak "APIClient: 'username' is required" unless $args{username};
    croak "APIClient: 'password' is required" unless $args{password};

    my $self = {
        host       => $args{host},
        port       => $args{port}       // 8153,
        username   => $args{username},
        password   => $args{password},
        ssl_verify => $args{ssl_verify} // 0,
        ca_cert    => $args{ca_cert},
        # QuantaStor finishes some calls after more than 30 s (a volume enum on
        # a large grid, an ACL change waiting on SCST); a client that gives up
        # first reports a failure for work the appliance then completes.
        timeout    => $args{timeout}    // 120,
        max_size   => exists $args{max_size} ? $args{max_size} : $DEFAULT_MAX_SIZE,

        # Optional logger: a coderef that accepts ($level, $message).
        # Defaults to a no-op so the module works without PVE's syslog.
        logger => $args{logger} // sub {},

        # Inject a pre-built UA for testing; otherwise built lazily.
        _ua     => $args{_ua},
        _ua_pid => undef,

        # Pool scope for volume lookups. When set, volume_get falls back to
        # an enum+filter if storageVolumeGet returns "multiple matches" (which
        # happens when two pools on the same appliance share a volume name).
        pool_id    => $args{pool_id},
        _pool_uuid => $args{_pool_uuid},

        # Coderef receiving seconds-to-sleep. Default is Time::HiRes::sleep;
        # tests inject sub {} so polling loops are instant.
        _sleep => $args{_sleep} // sub { Time::HiRes::sleep($_[0]) },

        # Injectable wall clock for bounded wait loops.
        _time  => $args{_time}  // sub { time() },
    };

    return bless $self, $class;
}

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

sub _conn_cache_key {
    my ($self) = @_;
    return join('|',
        $$,
        $self->{host},
        $self->{port},
        $self->{ssl_verify} ? 1 : 0,
        $self->{ca_cert} // '',
    );
}

# Returns (and caches) the LWP::UserAgent instance with persistent keep-alive.
# Rebuilds automatically after fork() so parent and child never share TLS sockets.
sub _ua {
    my ($self) = @_;
    if ($self->{_ua}) {
        return $self->{_ua}
            if !defined $self->{_ua_pid} || $self->{_ua_pid} == $$;
        delete $self->{_ua};
        delete $self->{_ua_pid};
    }

    my $ckey = $self->_conn_cache_key();
    my $conn_cache = $CONN_CACHES{$ckey} //= LWP::ConnCache->new(total_capacity => 4);

    my $ua = LWP::UserAgent->new(
        timeout    => $self->{timeout},
        conn_cache => $conn_cache,
    );
    $ua->max_size($self->{max_size}) if defined $self->{max_size};

    if ($self->{ca_cert}) {
        $ua->ssl_opts(
            SSL_ca_file     => $self->{ca_cert},
            verify_hostname => 1,
        );
    } elsif ($self->{ssl_verify}) {
        # Verify against the system CA bundle.
        $ua->ssl_opts(
            SSL_verify_mode => 1,
            verify_hostname => 1,
        );
    } else {
        $ua->ssl_opts(
            SSL_verify_mode => 0,
            verify_hostname => 0,
        );
    }

    $ua->default_header('Accept' => 'application/json');
    $ua->default_header('Accept-Encoding' => 'gzip, deflate');

    # Send HTTP Basic credentials PREEMPTIVELY on every request, rather than
    # via $ua->credentials() (challenge-response). QuantaStor's REST endpoints
    # do not reliably issue a 401 WWW-Authenticate Basic challenge — some
    # versions answer an unauthenticated request with an err=26 body under
    # HTTP 200 instead — and $ua->credentials() only attaches the Authorization
    # header if BOTH the netloc AND the realm string in that challenge match.
    # When no challenge arrives (or the realm differs across QuantaStor
    # versions), LWP silently sends no credentials and the appliance returns
    # "[err=26] Authentication check failed" — indistinguishable from a wrong
    # password, even though the password is correct (verifiable via `curl -u`,
    # which also sends Basic preemptively). Setting the header directly removes
    # all dependence on the challenge and realm; this matches curl and the
    # legacy LunCmd plugin, both proven against field appliances.
    my $token = encode_base64("$self->{username}:$self->{password}", '');
    $ua->default_header('Authorization' => "Basic $token");

    $self->{_ua}     = $ua;
    $self->{_ua_pid} = $$;
    return $ua;
}

# Attempts for a read that fails with QuantaStor's transient TypeNotFound.
my $TYPENOTFOUND_ATTEMPTS = 3;

# Execute a QuantaStor API call.
# Returns the decoded Perl data structure on success.
# Dies with a descriptive message on HTTP or API-level failure.
#
# Appliances whose REST service shares one SOAP client across threads fail
# concurrent calls now and then with TypeNotFound. Reads (*Get, *Enum) are
# retried; writes are not, since a failed write may still have taken effect.
sub _get {
    my ($self, $method, %params) = @_;

    my $read_only = $method =~ /(?:Get|Enum)$/;
    for my $attempt (1 .. $TYPENOTFOUND_ATTEMPTS) {
        my $data = eval { $self->_get_once($method, %params) };
        my $err  = $@;
        return $data unless $err;
        die $err unless $read_only
            && ($err =~ /TypeNotFound/ || $err =~ /\(HTTP 500 Server closed connection/i)
            && $attempt < $TYPENOTFOUND_ATTEMPTS;
        $self->{logger}->(warning => "APIClient: '$method' failed with QuantaStor's "
            . "transient TypeNotFound (attempt $attempt/$TYPENOTFOUND_ATTEMPTS), retrying: $err");
        $self->{_sleep}->(1);
    }
}

# Execute a single QuantaStor API call, without retries.
sub _get_once {
    my ($self, $method, %params) = @_;

    my $url = sprintf('https://%s:%d/qstorapi/%s',
        $self->{host}, $self->{port}, $method);

    # Build query string — skip undef and empty-string values.
    my @pairs;
    for my $key (sort keys %params) {
        next unless defined $params{$key} && $params{$key} ne '';
        push @pairs, uri_escape($key) . '=' . uri_escape("$params{$key}");
    }
    $url .= '?' . join('&', @pairs) if @pairs;

    $self->{logger}->(debug => "APIClient: GET $url");

    my $response = $self->_ua->get($url);
    my $aborted  = $response->can('header') ? $response->header('Client-Aborted') : undef;

    unless ($response->is_success) {
        croak sprintf(
            "QuantaStor API call '%s' failed (HTTP %s)",
            $method, $response->status_line
        );
    }

    if (defined $aborted) {
        croak "QuantaStor API call '$method' response truncated (Client-Aborted: $aborted)";
    }

    my $content = _decode_bounded($response, $self->{max_size}, $method);
    unless (defined $content && length $content) {
        croak "QuantaStor API call '$method' returned an empty response";
    }

    my $data = eval { $JSON_CODEC->decode($content) };
    if ($@) {
        croak "QuantaStor API call '$method' returned invalid JSON: $@\nBody: $content";
    }

    # Surface API-level errors returned as { RestError => "..." }
    if (ref $data eq 'HASH' && defined $data->{RestError}) {
        croak "QuantaStor API error in '$method': $data->{RestError}";
    }

    return $data;
}

# Decode HTTP response body while enforcing $limit during streaming
# decompression so a compact compressed payload cannot expand unboundedly.
sub _decode_bounded {
    my ($response, $limit, $method) = @_;

    if (!$response->can('header') || !$response->can('content')) {
        my $body = $response->decoded_content(charset => 'none');
        if (defined $limit && defined $body && length($body) > $limit) {
            croak "QuantaStor API call '$method' decoded response exceeded max_size ($limit bytes)";
        }
        return $body;
    }

    my @encs = grep { length $_ && $_ ne 'identity' }
               map  { lc $_ }
               map  { split /\s*,\s*/, $_ }
               grep { defined $_ }
               $response->header('Content-Encoding');

    my $data = $response->content;
    return $data unless defined $data && length $data;

    unless (@encs) {
        if (defined $limit && length($data) > $limit) {
            croak "QuantaStor API call '$method' response exceeded max_size ($limit bytes)";
        }
        return $data;
    }

    for my $enc (reverse @encs) {
        unless ($enc eq 'gzip' || $enc eq 'x-gzip' || $enc eq 'deflate') {
            croak "QuantaStor API call '$method' returned unsupported Content-Encoding '$enc'";
        }
        my $z = IO::Uncompress::AnyInflate->new(
            \$data,
            Transparent => 0,
            MultiStream => 1,
        ) or croak "QuantaStor API call '$method' failed to decode '$enc' body: "
                 . ($IO::Uncompress::AnyInflate::AnyInflateError // 'invalid stream');

        my $out = '';
        while (1) {
            my $want = 65536;
            if (defined $limit) {
                my $rem = ($limit - length($out)) + 1;
                $want = $rem if $rem < $want;
            }
            my $buf = '';
            my $n = $z->read($buf, $want);
            if (!defined $n || $n < 0) {
                croak "QuantaStor API call '$method' failed while inflating '$enc' body: "
                    . ($IO::Uncompress::AnyInflate::AnyInflateError // 'read error');
            }
            last if $n == 0;
            $out .= $buf;
            if (defined $limit && length($out) > $limit) {
                croak "QuantaStor API call '$method' decoded response exceeded max_size ($limit bytes)";
            }
        }
        $data = $out;
    }

    return $data;
}

sub _resolve_pool_uuid {
    my ($self) = @_;
    return undef unless defined $self->{pool_id} && length $self->{pool_id};

    (my $raw = $self->{pool_id}) =~ s/^qs-(?=[0-9a-fA-F]{4,}(?:-[0-9a-fA-F]{4,}){3,4}$)//;
    if ($raw =~ $UUID_RE) {
        $self->{_pool_uuid} = $raw;
        return $raw;
    }

    my $cache_key = join('|', $self->{host}, $self->{port}, $raw);
    my $now = $self->{_time}->();
    if (my $ent = $POOL_UUID_CACHE{$cache_key}) {
        if ($now - $ent->{ts} < $POOL_UUID_TTL) {
            return $ent->{uuid};
        }
        delete $POOL_UUID_CACHE{$cache_key};
    }

    my $pool = $self->pool_get($raw);
    croak "APIClient: pool_get('$raw') returned no pool id"
        unless ref $pool eq 'HASH' && defined $pool->{id} && length $pool->{id};
    $POOL_UUID_CACHE{$cache_key} = { uuid => $pool->{id}, ts => $now };
    return $pool->{id};
}

# ---------------------------------------------------------------------------
# Storage pool operations
# ---------------------------------------------------------------------------

=head2 pool_get($pool_id)

Returns pool metadata including C<size> and C<freeSpace> (bytes).

=cut

sub pool_get {
    my ($self, $pool_id) = @_;
    croak "pool_get: pool_id is required" unless defined $pool_id && length $pool_id;
    return $self->_get('storagePoolGet', storagePool => $pool_id);
}

=head2 pool_enum()

Returns an arrayref of all storage pool objects visible on this appliance.

=cut

sub pool_enum {
    my ($self) = @_;
    my $result = $self->_get('storagePoolEnum');
    # Normalize: single-pool appliances may return a bare hash instead of a
    # one-element array. Callers always iterate the result.
    $result = [$result] if ref $result eq 'HASH';
    return $result // [];
}

# ---------------------------------------------------------------------------
# Volume operations
# ---------------------------------------------------------------------------

=head2 volume_enum($vol_list)

Returns an arrayref of volume objects visible on this appliance.
When optional arrayref C<$vol_list> (volume names or UUIDs) is provided, passes
C<storageVolumeList> in batches of 50 so QuantaStor returns only those objects
instead of enumerating the entire grid.

=cut

sub volume_enum {
    my ($self, $vol_list) = @_;
    if (ref $vol_list eq 'ARRAY') {
        return [] unless @$vol_list;
        my @all;
        my $batch = 50;
        for (my $i = 0; $i < @$vol_list; $i += $batch) {
            my $end = $i + $batch - 1;
            $end = $#$vol_list if $end > $#$vol_list;
            my @chunk = @{$vol_list}[$i .. $end];
            my $result = $self->_get('storageVolumeEnum', storageVolumeList => join(',', @chunk));
            $result = [$result] if ref $result eq 'HASH';
            push @all, @$result if ref $result eq 'ARRAY';
        }
        return \@all;
    }
    my $result = $self->_get('storageVolumeEnum');
    $result = [$result] if ref $result eq 'HASH';
    return $result // [];
}

=head2 volume_get($name_or_uuid)

Returns a single volume object. Dies if the volume does not exist.

=cut

sub volume_get {
    my ($self, $vol) = @_;
    croak "volume_get: vol is required" unless defined $vol && length $vol;

    my $result = eval { $self->_get('storageVolumeGet', storageVolume => $vol) };
    if (!$@) {
        if (defined $self->{pool_id} && length $self->{pool_id}) {
            my $expected = $self->_resolve_pool_uuid();
            if (defined $expected) {
                my $got_pool = (ref $result eq 'HASH'
                    && defined $result->{storagePoolId}
                    && length $result->{storagePoolId})
                    ? $result->{storagePoolId}
                    : undef;
                if (!defined $got_pool) {
                    return $self->_volume_get_by_pool_name($vol);
                }
                if (lc($got_pool) ne lc($expected)) {
                    croak "volume_get: volume '$vol' could not be found in pool $expected [err=5]";
                }
            }
        }
        return $result;
    }

    # storageVolumeGet fails with "multiple matches" when two pools on the same
    # appliance share a volume name. If we have a pool scope, resolve via enum.
    if ($@ =~ /multiple matches/i && $self->{pool_id}) {
        return $self->_volume_get_by_pool_name($vol);
    }
    die $@;
}

=head2 volume_get_or_undef($name_or_uuid)

Like L</volume_get>, but returns C<undef> when the volume does not exist
instead of dying. Useful for idempotent delete paths where "already gone"
is success, not a failure.

QuantaStor's not-found error reads
C<Specified StorageVolume object ... could not be found. [err=5]>; any other
error propagates. Mirrors L</host_get>'s undef-on-not-found contract.

=cut

sub volume_get_or_undef {
    my ($self, $vol) = @_;
    croak "volume_get_or_undef: vol is required" unless defined $vol && length $vol;

    my $result = eval { $self->volume_get($vol) };
    if ($@) {
        # Never swallow a failed pool lookup (e.g. renamed/missing pool_id) as
        # "volume not found" — callers like free_image would report success
        # without deleting the volume.
        die $@ if $@ =~ /\b(?:storagePoolGet|pool_get)\b/i;
        return undef if $@ =~ /could not be found|\berr=5\b/i;
        die $@;
    }
    return $result;
}

# Enumerate all volumes and return the one matching $name in $self->{pool_id}.
sub _volume_get_by_pool_name {
    my ($self, $name) = @_;

    my $pool_uuid = $self->_resolve_pool_uuid();
    my $vols      = $self->volume_enum();

    my @matches = grep {
        ref $_ eq 'HASH' &&
        (($_->{name} // '') eq $name || lc($_->{id} // '') eq lc($name)) &&
        lc($_->{storagePoolId} // '') eq lc($pool_uuid)
    } @$vols;

    # Phrase as a not-found error ("could not be found") so volume_get_or_undef's
    # matcher recognizes it — otherwise the idempotent delete paths (free_image,
    # volume_snapshot_delete) would hard-die when a name exists in another pool
    # but is absent from ours.
    croak "volume_get: volume '$name' could not be found in pool $pool_uuid [err=5]"
        unless @matches;

    return $matches[0];
}

=head2 volume_create($name, $size_kb, $pool_id, %opts)

Creates a new volume. C<$size_kb> is in kilobytes (the API expects bytes;
this method performs the conversion). Returns the new volume object.

Optional: C<description>, C<thin> (default 1 — thin provisioned; pass 0 for
a fully reserved volume).

=cut

sub volume_create {
    my ($self, $name, $size_kb, $pool_id, %opts) = @_;
    croak "volume_create: name is required"    unless defined $name    && length $name;
    croak "volume_create: size_kb is required" unless defined $size_kb && $size_kb > 0;
    croak "volume_create: pool_id is required" unless defined $pool_id && length $pool_id;

    # thinProvisioned must be sent explicitly: an absent boolean is treated as
    # false by the API, which creates the volume 100% space-reserved (thick).
    return $self->_get('storageVolumeCreate',
        name            => $name,
        size            => $size_kb * 1024,   # KB -> bytes
        provisionableId => $pool_id,
        thinProvisioned => ($opts{thin} // 1) ? 'true' : 'false',
        description     => $opts{description} // 'Created by Proxmox VE Plugin',
    );
}

=head2 volume_delete($vol_id, %opts)

Deletes a volume by UUID. Defaults are safe: C<deleteOptions=0> (no cascade)
and C<flags=0> (no force) — QuantaStor rejects if children exist or the
volume is busy. Callers that explicitly want destructive semantics pass
C<delete_options =E<gt> 4> (cascade children) and/or C<flags =E<gt> 2> (force).

=cut

sub volume_delete {
    my ($self, $vol_id, %opts) = @_;
    croak "volume_delete: vol_id is required" unless defined $vol_id && length $vol_id;

    return $self->_get('storageVolumeDelete',
        storageVolumeList => $vol_id,
        deleteOptions     => $opts{delete_options} // 0,
        flags             => $opts{flags}          // 0,
    );
}

=head2 volume_resize($vol_id, $pool_id, $new_size_bytes, %opts)

Grows a volume to C<$new_size_bytes>.  Shrinking is not supported by
QuantaStor.  C<$pool_id> is the pool name or UUID that owns the volume.
Optional C<flags> (default 0).

=cut

sub volume_resize {
    my ($self, $vol_id, $pool_id, $new_size_bytes, %opts) = @_;
    croak "volume_resize: vol_id is required"        unless defined $vol_id        && length $vol_id;
    croak "volume_resize: pool_id is required"       unless defined $pool_id       && length $pool_id;
    croak "volume_resize: new_size_bytes is required" unless defined $new_size_bytes && $new_size_bytes > 0;

    return $self->_get('storageVolumeResize',
        storageVolume   => $vol_id,
        provisionableId => $pool_id,
        newSizeInBytes  => int($new_size_bytes),
        flags           => $opts{flags} // 0,
    );
}

=head2 volume_modify($vol_id, $new_name, %opts)

Renames a volume. Optional: C<description>.

=cut

sub volume_modify {
    my ($self, $vol_id, $new_name, %opts) = @_;
    croak "volume_modify: vol_id is required"   unless defined $vol_id   && length $vol_id;
    croak "volume_modify: new_name is required" unless defined $new_name && length $new_name;

    return $self->_get('storageVolumeModify',
        storageVolume  => $vol_id,
        newName        => $new_name,
        newDescription => $opts{description} // 'Modified by Proxmox VE Plugin',
    );
}

=head2 volume_snapshot($vol_name, $snap_name, %opts)

Takes a snapshot of C<$vol_name> named C<$snap_name>.

=cut

sub volume_snapshot {
    my ($self, $vol_name, $snap_name, %opts) = @_;
    croak "volume_snapshot: vol_name is required"  unless defined $vol_name  && length $vol_name;
    croak "volume_snapshot: snap_name is required" unless defined $snap_name && length $snap_name;

    return $self->_get('storageVolumeSnapshot',
        storageVolume => $vol_name,
        snapshotName  => $snap_name,
        description   => $opts{description} // 'Snapshot created by Proxmox VE Plugin',
    );
}

=head2 volume_rollback($vol_id, $snap_name)

Rolls a volume back to C<$snap_name>. The snapshot must be the most recent.

=cut

sub volume_rollback {
    my ($self, $vol_id, $snap_name) = @_;
    croak "volume_rollback: vol_id is required"    unless defined $vol_id    && length $vol_id;
    croak "volume_rollback: snap_name is required" unless defined $snap_name && length $snap_name;

    return $self->_get('storageVolumeRollback',
        storageVolume  => $vol_id,
        snapshotVolume => $snap_name,
    );
}

=head2 volume_clone($vol_name, $clone_name, %opts)

Clones C<$vol_name> (typically a snapshot) into a new independent volume.

=cut

sub volume_clone {
    my ($self, $vol_name, $clone_name, %opts) = @_;
    croak "volume_clone: vol_name is required"   unless defined $vol_name   && length $vol_name;
    croak "volume_clone: clone_name is required" unless defined $clone_name && length $clone_name;

    return $self->_get('storageVolumeClone',
        storageVolume => $vol_name,
        cloneName     => $clone_name,
        description   => $opts{description} // 'Clone created by Proxmox VE Plugin',
    );
}

# ---------------------------------------------------------------------------
# ACL operations
# ---------------------------------------------------------------------------

=head2 volume_acl_add($vol_id, $host_iqn)

Grants the host identified by C<$host_iqn> access to volume C<$vol_id>.

=cut

sub volume_acl_add {
    my ($self, $vol_id, $host_iqn) = @_;
    croak "volume_acl_add: vol_id is required"   unless defined $vol_id   && length $vol_id;
    croak "volume_acl_add: host_iqn is required" unless defined $host_iqn && length $host_iqn;

    return $self->_get('storageVolumeAclAddRemoveEx',
        storageVolumeList => $vol_id,
        host              => $host_iqn,
        modType           => 0,   # 0 = add
    );
}

=head2 volume_acl_remove($vol_id, $host_id)

Revokes access for host C<$host_id> from volume C<$vol_id>.
C<$host_id> may be the host's UUID or its IQN.

=cut

sub volume_acl_remove {
    my ($self, $vol_id, $host_id) = @_;
    croak "volume_acl_remove: vol_id is required"  unless defined $vol_id  && length $vol_id;
    croak "volume_acl_remove: host_id is required" unless defined $host_id && length $host_id;

    return $self->_get('storageVolumeAclAddRemoveEx',
        storageVolumeList => $vol_id,
        host              => $host_id,
        modType           => 1,   # 1 = remove
    );
}

# ---------------------------------------------------------------------------
# Session operations
# ---------------------------------------------------------------------------

=head2 session_enum($vol_name)

Returns an arrayref of active iSCSI sessions for C<$vol_name>.
An empty arrayref means the volume is not currently attached to any host.

=cut

sub session_enum {
    my ($self, $vol_name) = @_;
    croak "session_enum: vol_name is required" unless defined $vol_name && length $vol_name;

    # session_enum may return an empty list (not a RestError) when no sessions
    # exist — treat that as a valid empty arrayref.
    my $result = eval { $self->_get('sessionEnum', storageVolume => $vol_name) };
    if ($@) {
        return [] if $@ =~ /no sessions/i;
        die $@;
    }
    return $result // [];
}

=head2 wait_for_session_gone($vol_name, $max_wait)

Polls C<session_enum> until QuantaStor reports no active iSCSI sessions on
C<$vol_name>, or C<$max_wait> seconds elapse. Returns 1 once empty, 0 on
timeout. Default C<$max_wait> is 200 seconds; polling interval is 1 second.

This complements ISCSIManager's C<wait_for_logout>: after the PVE-side
iscsiadm session record is gone, QuantaStor may still consider the session
active while its own GC catches up. Operations like volume_rollback and
volume_modify reject on an "active session" — call this method between the
local logout and the server-side mutation to bridge the gap.

The 200s default is not arbitrary: C<sessionEnum> answers from DB rows that
only CSessionManager refreshes, and that cycle has a hardcoded 180s floor
(C<OSN_SESSION_UPDATE_TIMEOUT_MIN>). It cannot be tuned down — appliance
config values below 60 are silently raised to 180, so the shipped
C<session_update_timeout_min=20> is misleading. A logged-out session is
therefore still reported active for up to ~180s (measured: 179s). Anything
shorter makes rollback fail *deterministically* rather than occasionally, and
the failed PVE task leaves a lock that blocks every later start.

=cut

sub wait_for_session_gone {
    my ($self, $vol_name, $max_wait) = @_;
    croak "wait_for_session_gone: vol_name is required"
        unless defined $vol_name && length $vol_name;
    $max_wait //= 200;   # must exceed QS's 180s session-manager cycle; see POD

    # Stepped backoff (1, 1, 2, 2, 3, 5, 5, ...) cuts ~180s GC polling from
    # ~181 RPCs down to ~41 while preserving fast detection for quick clears
    # and honoring real wall-clock deadlines.
    my @schedule    = (1, 1, 2, 2, 3, 5);
    my $step_idx    = 0;
    my $start       = $self->{_time}->();
    my $sim_elapsed = 0;

    while (1) {
        my $sessions = eval { $self->session_enum($vol_name) };
        if (!$@ && ref $sessions eq 'ARRAY' && @$sessions == 0) {
            return 1;
        }

        my $real_elapsed = $self->{_time}->() - $start;
        my $elapsed = $real_elapsed > $sim_elapsed ? $real_elapsed : $sim_elapsed;
        last if $elapsed >= $max_wait;

        my $delay = $schedule[$step_idx];
        $step_idx++ if $step_idx < $#schedule;
        my $remaining = $max_wait - $elapsed;
        $delay = $remaining if $delay > $remaining;
        last if $delay <= 0;

        $self->{_sleep}->($delay);
        $sim_elapsed += $delay;
    }

    $self->{logger}->(warning =>
        "APIClient: timeout waiting for QuantaStor sessions to clear on '$vol_name'");
    return 0;
}

# ---------------------------------------------------------------------------
# Host operations
# ---------------------------------------------------------------------------

=head2 host_get($iqn_or_name)

Returns the host object, or C<undef> if not found (RestError "Failed to locate
host" is silently converted to undef; other errors propagate).

=cut

sub host_get {
    my ($self, $host) = @_;
    croak "host_get: host is required" unless defined $host && length $host;

    my $result = eval { $self->_get('hostGet', host => $host) };
    if ($@) {
        # "Failed to locate host" is expected when the host has not been
        # registered yet — return undef so callers can treat it as "not found".
        return undef if $@ =~ /Failed to locate host/i;
        die $@;
    }
    return $result;
}

=head2 host_add($hostname, $iqn, %opts)

Registers a new initiator host. Returns the created host object.
Optional: C<ip_address>, C<host_type>, C<description>.

=cut

sub host_add {
    my ($self, $hostname, $iqn, %opts) = @_;
    croak "host_add: hostname is required" unless defined $hostname && length $hostname;
    croak "host_add: iqn is required"      unless defined $iqn      && length $iqn;

    return $self->_get('hostAdd',
        hostname    => $hostname,
        iqn         => $iqn,
        ipAddress   => $opts{ip_address} // '',
        hostType    => $opts{host_type}  // '',
        description => $opts{description} // 'Added by Proxmox VE Plugin',
    );
}

=head2 host_remove($host_id)

Removes a registered host by UUID or IQN.

=cut

sub host_remove {
    my ($self, $host_id) = @_;
    croak "host_remove: host_id is required" unless defined $host_id && length $host_id;
    return $self->_get('hostRemove', host => $host_id);
}

# ---------------------------------------------------------------------------
# Utility: ensure this node is registered as a host
# ---------------------------------------------------------------------------

=head2 ensure_host_registered($hostname, $iqn, %opts)

Idempotent helper: looks up the host by IQN and registers it if not found.
Returns the host UUID either way.

=cut

sub ensure_host_registered {
    my ($self, $hostname, $iqn, %opts) = @_;
    croak "ensure_host_registered: hostname is required" unless defined $hostname && length $hostname;
    croak "ensure_host_registered: iqn is required"      unless defined $iqn      && length $iqn;

    # Additional initiator ports (FC hosts usually have two WWPNs) join the
    # same host object so one ACL covers every path.
    my @extra = @{ $opts{extra_initiators} // [] };
    delete $opts{extra_initiators};

    my $host = $self->host_get($iqn);
    my $host_id;
    if (defined $host) {
        $self->{logger}->(debug => "APIClient: host '$iqn' already registered (id=$host->{id})");
        $host_id = $host->{id};
    } else {
        $self->{logger}->(info => "APIClient: registering new host '$hostname' ($iqn)");
        my $result = $self->host_add($hostname, $iqn, %opts);

        # hostAdd returns { obj => { id => ..., ... }, task => ... }
        my $new_host = (ref $result eq 'HASH' && $result->{obj}) ? $result->{obj} : $result;
        croak "host_add response missing 'id'" unless defined $new_host->{id};
        $host_id = $new_host->{id};
    }

    for my $init (@extra) {
        # hostGet resolves any registered initiator, so a hit means it is
        # already attached to some host; only add the ones QuantaStor lacks.
        next if defined $self->host_get($init);
        $self->{logger}->(info => "APIClient: adding initiator '$init' to host '$hostname'");
        $self->host_initiator_add($host_id, $init);
    }

    return $host_id;
}

=head2 host_initiator_add($host, $initiator)

Adds an extra IQN or WWPN to an existing host entry (C<hostInitiatorAdd>).

=cut

sub host_initiator_add {
    my ($self, $host, $initiator) = @_;
    croak "host_initiator_add: host is required"      unless defined $host      && length $host;
    croak "host_initiator_add: initiator is required" unless defined $initiator && length $initiator;

    return $self->_get('hostInitiatorAdd',
        host => $host,
        iqn  => $initiator,
    );
}

1;
