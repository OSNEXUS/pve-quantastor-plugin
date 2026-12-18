package PVE::Storage::QuantaStor::APIClient;

use strict;
use warnings;
use Carp qw(croak);
use Encode qw(encode_utf8);
use Socket qw(AF_INET6 inet_pton);
use Digest::SHA qw(sha256_hex);
use URI::Escape qw(uri_escape);
use MIME::Base64 qw(encode_base64);
use LWP::UserAgent;
use LWP::ConnCache;
use LWP::Protocol::https ();
use IO::Socket::SSL qw(SSL_WANT_READ SSL_WANT_WRITE);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC sleep);
use IO::Uncompress::AnyInflate ();
use JSON::PP ();
use PVE::Storage::QuantaStor::TaskAbort qw($TASK_ABORT);

# Large grid enumerations are expensive to decode in pure Perl.
my $JSON = eval { require JSON::XS;         JSON::XS->new->utf8->allow_nonref }
        // eval { require Cpanel::JSON::XS; Cpanel::JSON::XS->new->utf8->allow_nonref }
        // JSON::PP->new->utf8->allow_nonref;

# Allow appliance-wide volume and snapshot listings while bounding both
# the HTTP response and its decoded size. Pool scans use a smaller limit.
my $DEFAULT_MAX_SIZE = 256 * 1024 * 1024;
my $UUID_RE = qr/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

# Cache pool name -> UUID across hooks to avoid repeated storagePoolGet calls.
# A rename can change the mapping, so expire entries even on reused clients.
my %POOL_UUID_CACHE;
my $POOL_UUID_TTL = 300;

sub _reset_caches {
    %POOL_UUID_CACHE = ();
}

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

sub _validate_host {
    my ($raw, $storeid) = @_;
    croak "APIClient: 'host' is required" unless defined $raw;

    # Bare or bracketed IPv6 literal, without a port or zone identifier.
    if ($raw =~ /\A\[([0-9a-fA-F:.]+)\]\z/ || $raw =~ /\A([0-9a-fA-F:.]+)\z/) {
        my $host = $1;
        return $host if inet_pton(AF_INET6, $host);
    }

    # IPv4 or hostname, including underscores and an optional final dot.
    if ($raw =~ /\A([A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?\.?)\z/) {
        return $1;
    }

    # Keep invalid input from inserting control characters into diagnostics.
    $raw =~ s/([\x00-\x1f\x7f])/sprintf('\\x%02x', ord($1))/ge;
    my $where = defined $storeid ? " for storage '$storeid'" : '';
    die "invalid api_host '$raw'$where\n";
}

sub _format_host_for_url {
    my ($host) = @_;
    return ($host =~ /:/) ? "[$host]" : $host;
}

sub new {
    my ($class, %args) = @_;

    my $host = _validate_host($args{host}, $args{storeid});
    croak "APIClient: 'username' is required" unless defined $args{username} && length $args{username};
    croak "APIClient: 'password' is required" unless defined $args{password} && length $args{password};

    my $port = $args{port} // 8153;
    croak "APIClient: 'port' must be an integer between 1 and 65535"
        unless defined $port && $port =~ /^(\d+)$/ && $1 >= 1 && $1 <= 65535;
    $port = int($1);

    my $self = {
        host       => $host,
        url_host   => _format_host_for_url($host),
        port       => $port,
        username   => $args{username},
        password   => $args{password},
        ssl_verify => $args{ssl_verify} // 0,
        ca_cert    => $args{ca_cert},
        # QuantaStor finishes some calls after more than 30 s (a volume enum on
        # a large grid, an ACL change waiting on SCST); a client that gives up
        # first reports a failure for work the appliance then completes.
        timeout    => $args{timeout}    // 120,
        max_size   => $args{max_size}   // $DEFAULT_MAX_SIZE,

        # Optional logger: a coderef that accepts ($level, $message).
        # Defaults to a no-op so the module works without PVE's syslog.
        logger => $args{logger} // sub {},

        # Inject a pre-built UA for testing; otherwise built lazily.
        _ua     => $args{_ua},
        _ua_pid => $$,

        # Pre-computed Basic auth header (sent preemptively via default_header
        # with max_redirect => 0 and protocols_allowed => ['https']).
        # Encode each field independently so a UTF-8-flagged username cannot
        # upgrade (and double-encode) raw UTF-8 bytes read from a password file.
        _auth_header => do {
            my $u = utf8::is_utf8($args{username}) ? encode_utf8($args{username}) : $args{username};
            my $p = utf8::is_utf8($args{password}) ? encode_utf8($args{password}) : $args{password};
            'Basic ' . encode_base64("$u:$p", '');
        },

        # Pool scope for volume lookups. When set, volume_get falls back to
        # an enum+filter if storageVolumeGet returns "multiple matches" (which
        # happens when two pools on the same appliance share a volume name).
        pool_id => $args{pool_id},

        # Accept fractional seconds when a poll leaves less than a second.
        _sleep => $args{_sleep} // sub { sleep $_[0] },

        # Deadlines and cache ages must not depend on wall-clock changes.
        _time  => $args{_time}  // sub { clock_gettime(CLOCK_MONOTONIC) },
    };

    return bless $self, $class;
}

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

# Returns (and caches) the LWP::UserAgent instance.
sub _ua {
    my ($self) = @_;
    return $self->{_ua} if $self->{_ua} && $self->{_ua_pid} == $$;

    my $ua = LWP::UserAgent->new(
        timeout           => $self->{timeout},
        conn_cache        => LWP::ConnCache->new(total_capacity => 1),
        max_redirect      => 0,
        protocols_allowed => ['https'],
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
    $ua->default_header('Authorization' => $self->{_auth_header});

    $self->{_ua_pid} = $$;
    $self->{_ua} = $ua;
    return $ua;
}

# Attempts for a read that fails with QuantaStor's transient TypeNotFound
# or transient HA-failover transport errors (502/503/504/connection reset).
my $READ_RETRY_ATTEMPTS = 3;

# Older Socket versions lack the Linux TCP_USER_TIMEOUT constant.
my $TCP_USER_TIMEOUT = eval { Socket::TCP_USER_TIMEOUT() } // 18;
die $@ if $@ =~ $TASK_ABORT;

# Execute a QuantaStor API call.
# Returns the decoded Perl data structure on success.
# Dies with a descriptive message on HTTP or API-level failure.
#
# Appliances whose REST service shares one SOAP client across threads fail
# concurrent calls now and then with TypeNotFound. Reads (*Get, *Enum) are
# retried on TypeNotFound and transient 502/503/504/connection errors; writes
# are never retried automatically, since a failed write may have taken effect.
sub _get {
    my ($self, $method, %params) = @_;

    return $self->_get_once($method, undef, %params) unless $method =~ /(?:Get|Enum)$/;

    # Each attempt's per-socket-operation timeout is capped to the remaining
    # budget. Restore the cached UA's timeout for subsequent operations.
    my $deadline = $self->{_time}->() + $self->{timeout};
    my $ua = $self->_ua;
    my $timeout = $ua->can('timeout') ? $ua->timeout : undef;
    my $remaining = $self->{timeout};
    for my $attempt (1 .. $READ_RETRY_ATTEMPTS) {
        my $limit = defined $timeout && $remaining > 0 && ($timeout <= 0 || $remaining < $timeout);
        $ua->timeout($remaining) if $limit;
        my $retry_http;
        my $data = eval { $self->_get_once($method, \$retry_http, %params) };
        my $err  = $@;
        $ua->timeout($timeout) if $limit;
        return $data unless $err;
        die $err if $err =~ $TASK_ABORT || $err =~ /\berr=26\b/i;
        # A JSON decoder error can quote the same text from a malformed body.
        my $is_tnf = $err =~ /\AQuantaStor API error in .*TypeNotFound/s;
        die $err unless ($is_tnf || $retry_http) && $attempt < $READ_RETRY_ATTEMPTS;
        my $delay = $is_tnf ? 1 : $attempt;
        die $err if $self->{_time}->() + $delay >= $deadline;
        if ($is_tnf) {
            $self->{logger}->(warning => "APIClient: '$method' failed with QuantaStor's "
                . "transient TypeNotFound (attempt $attempt/$READ_RETRY_ATTEMPTS), retrying: $err");
        } else {
            $self->{logger}->(warning => "APIClient: '$method' hit transient error "
                . "(attempt $attempt/$READ_RETRY_ATTEMPTS), retrying: $err");
        }
        $self->{_sleep}->($delay);
        $remaining = $deadline - $self->{_time}->();
        die $err if $remaining <= 0;
        $remaining = $self->{timeout} if $remaining > $self->{timeout};
    }
}

sub _retryable_http_error {
    my ($response, $method, $aborted) = @_;
    my $status = $response->status_line;
    my $internal = $response->can('header')
        && ($response->header('Client-Warning') // '') eq 'Internal response';

    # The ACL add loop retries appliance 5xx responses. For LWP failures
    # only a failed connect proves that the write was never sent.
    if ($method eq 'storageVolumeAclAddRemoveEx') {
        return 0 if defined $aborted;
        return $status =~ /\A5\d\d\b/ unless $internal;
        my ($reason) = $status =~ /\A500 Can't connect to \S+ \((.*)\)\z/i;
        return 0 unless defined $reason;
        return $reason =~ /\AConnection (?:refused|reset(?: by peer)?|timed out)\z/i
            || $reason =~ /\A(?:timed out|No route to host|Network is unreachable|TLS handshake timed out)\z/i;
    }

    my $gateway_error = $status =~ /\A(?:502|503|504)\b/;

    # On a body read failure LWP keeps the original status, even 200.
    # Match only socket errors, not max_size, timeouts or malformed chunks.
    if (defined $aborted) {
        return 0 unless $aborted eq 'die' && ($response->is_success || $gateway_error);
        my $cause = $response->header('X-Died') // '';
        $cause =~ s/\A(?:Entity body )?read failed:\s*//i;
        return $cause =~ /\A(?:Connection reset|Broken pipe|EOF when chunk header expected)\b/i
            || $cause =~ /\A(?:unexpected )?EOF(?: at |\z)/i;
    }
    return 1 if $gateway_error;

    # LWP synthesizes a 500 on transport failure. Net::HTTP may prefix the
    # cause with the read phase (Status, Header). Never match appliance text.
    return 0 unless $internal;
    # Kernel errors on a stranded socket, not LWP's own "read timeout".
    return 1 if $status =~ /\A500 (?:Status|Header) read failed: (.*)/i
        && $1 =~ /\A(?:Connection timed out|No route to host|Network is unreachable)\b/i;
    $status =~ s/\A500 Can't connect to \S+//i;  # exclude the hostname from the match
    return $status =~ /\b(?:Connection reset|Broken pipe|EOF|Server closed connection|Connection refused)\b/i;
}

# LWP uses the same timeout for TCP, TLS and response reads. Limit only
# TCP attempts during a VIF move; TLS and the reply can take much longer.
# Scope the overrides to this UA and this synchronous call.
sub _request {
    my ($self, $method, $url) = @_;
    my $ua = $self->_ua;
    my $cache = $ua->can('conn_cache') && $ua->conn_cache;
    if ($cache) {
        # The REST API uses HTTP GET even for non-idempotent operations.
        if ($method =~ /(?:Get|Enum)$/) {
            $cache->drop(sub {
                my $age = time - $_[3];  # LWP stores wall-clock seconds
                return $age < 0 || $age >= 5;
            });
        } else {
            $cache->drop();
        }
    }

    my $connect = LWP::Protocol::https->can('_new_socket');
    no warnings 'redefine';
    local *LWP::Protocol::https::_new_socket = sub {
        my ($proto, $host, $port, $timeout) = @_;
        return $connect->(@_) if $proto->{ua} != $ua;

        # Retry only silent TCP/TLS timeouts during a VIF move. A hard
        # routing error must not stall the entire storage status pass.
        my $start = $self->{_time}->();
        my $deadline = $start + ($timeout || 5);
        my $peer = _format_host_for_url($host) . ":$port";
        # IO::Socket::SSL otherwise reuses the TCP timeout for the handshake.
        local *LWP::Protocol::https::Socket::connect_SSL = sub {
            my $left = $deadline - $self->{_time}->();
            die "Can't connect to $peer (Connection timed out)\n" if $left <= 0;
            return IO::Socket::SSL::connect_SSL($_[0], Timeout => $left);
        };
        while (1) {
            my $limit = $deadline - $start;
            $limit = 5 if $limit > 5;
            local $@;
            local $! = 0;
            local $IO::Socket::SSL::SSL_ERROR;
            my $socket = eval { $connect->($proto, $host, $port, $limit) };
            die $@ if $@ =~ $TASK_ABORT;
            if ($socket) {
                $socket->timeout($timeout);
                # Bound unacknowledged data from the first write, not the reply.
                if ($^O eq 'linux') {
                    eval { $socket->setsockopt(Socket::IPPROTO_TCP(), $TCP_USER_TIMEOUT, pack('i', 5000)) };
                    die $@ if $@ =~ $TASK_ABORT;
                }
                return $socket;
            }

            my $err = $@;
            my ($reason) = $err =~ /\ACan't connect to \S+(.*)/;
            die $err unless defined $reason;
            # An expired handshake leaves WANT_READ/WRITE and possibly a stale
            # $@. Fatal TLS errors can also leave EAGAIN, but never WANT_*.
            my $ssl_error = $IO::Socket::SSL::SSL_ERROR // 0;
            if ($ssl_error == SSL_WANT_READ || $ssl_error == SSL_WANT_WRITE) {
                $err = "Can't connect to $peer (TLS handshake timed out)\n";
            } elsif (!$!{ETIMEDOUT} && $reason !~ /\A \((?:Connection )?(?:timed out|timeout)\)\z/i) {
                die $err;
            }
            $start = $self->{_time}->();
            die $err if $start >= $deadline;
        }
    };
    return $ua->get($url, 'Authorization' => $self->{_auth_header});
}

# Execute a single QuantaStor API call, without retries.
sub _get_once {
    my ($self, $method, $retry_http, %params) = @_;

    my $url = sprintf('https://%s:%d/qstorapi/%s',
        $self->{url_host}, $self->{port}, $method);

    # Build query string — skip undef and empty-string values.
    # Encode upgraded character strings to UTF-8 bytes without double-encoding
    # already-encoded raw UTF-8 byte strings (mirrors Basic auth handling).
    my @pairs;
    for my $key (sort keys %params) {
        next unless defined $params{$key} && $params{$key} ne '';
        my $k = utf8::is_utf8($key) ? encode_utf8($key) : "$key";
        my $v = utf8::is_utf8($params{$key}) ? encode_utf8($params{$key}) : "$params{$key}";
        push @pairs, uri_escape($k) . '=' . uri_escape($v);
    }
    $url .= '?' . join('&', @pairs) if @pairs;

    $self->{logger}->(debug => "APIClient: GET $url");

    # Even a failed mutation may have committed. Invalidate before dispatch.
    delete $self->{_paths} if $method =~ /^storageVolume/ && $method !~ /(?:Get|Enum)$/;
    my $response = $self->_request($method, $url);
    my ($aborted, $cause);
    if ($response->can('header')) {
        $aborted = $response->header('Client-Aborted');
        $cause = $response->header('X-Died') if defined $aborted && $aborted eq 'die';
        # Restore PVE's exception before decoding a synthetic error or retrying.
        die "$cause\n" if defined $cause && $cause =~ $TASK_ABORT;
        if (($response->header('Client-Warning') // '') eq 'Internal response') {
            my $message = $response->message // '';
            die "$message\n" if $message =~ $TASK_ABORT;
        }
    }

    if (defined $aborted) {
        $$retry_http = _retryable_http_error($response, $method, $aborted) if $retry_http;
        my $msg = "QuantaStor API call '$method' response truncated (Client-Aborted: $aborted)";
        $msg .= ' (HTTP ' . $response->status_line . ')' unless $response->is_success;
        if (defined $cause) {
            $cause =~ s/[\r\n]+/ /g;
            $msg .= ': ' . substr($cause, 0, 256);
        }
        croak $msg;
    }

    unless ($response->is_success) {
        $$retry_http = _retryable_http_error($response, $method, $aborted) if $retry_http;
        # Surface structured RestError if the appliance returned bounded JSON with non-2xx.
        my $raw_len = $response->can('content') ? length($response->content // '') : 0;
        if ($raw_len <= 65536) {
            my $err_body = eval { _decode_bounded($response, 65536, $method) };
            die $@ if $@ =~ $TASK_ABORT;
            if (defined $err_body && length $err_body) {
                my $err_data = eval { $JSON->decode($err_body) };
                die $@ if $@ =~ $TASK_ABORT;
                if (ref $err_data eq 'HASH' && defined $err_data->{RestError} && !ref $err_data->{RestError}) {
                    croak "QuantaStor API error in '$method': $err_data->{RestError} (HTTP " . $response->status_line . ")";
                }
            }
        }
        croak sprintf(
            "QuantaStor API call '%s' failed (HTTP %s)",
            $method, $response->status_line
        );
    }

    my $content = _decode_bounded($response, $self->{max_size}, $method);
    unless (defined $content && length $content) {
        croak "QuantaStor API call '$method' returned an empty response";
    }

    my $data = eval { $JSON->decode($content) };
    if ($@) {
        die $@ if $@ =~ $TASK_ABORT;
        # Bound logged body excerpt to prevent reflecting large/unexpected responses.
        my $snippet = substr($content, 0, 160);
        $snippet =~ s/[\r\n]+/ /g;
        $self->{logger}->(debug => "APIClient: invalid JSON from '$method': $snippet");
        croak "QuantaStor API call '$method' returned invalid JSON: $@";
    }

    # Surface API-level errors returned as { RestError => "..." }
    if (ref $data eq 'HASH' && defined $data->{RestError}) {
        my $msg = ref $data->{RestError} ? $JSON->encode($data->{RestError}) : $data->{RestError};
        croak "QuantaStor API error in '$method': $msg";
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
               map  { split /[ \t]*,[ \t]*/, $_ }
               map  { s/\A[ \t]+|[ \t]+\z//gr }
               grep { defined $_ }
               $response->header('Content-Encoding');

    # A byte limit alone does not bound the work of decoding layers or empty members.
    croak "QuantaStor API call '$method' returned multiple content codings" if @encs > 1;

    my $data = $response->content;
    return $data unless defined $data && length $data;

    unless (@encs) {
        if (defined $limit && length($data) > $limit) {
            croak "QuantaStor API call '$method' response exceeded max_size ($limit bytes)";
        }
        return $data;
    }

    my ($enc) = @encs;
    unless ($enc eq 'gzip' || $enc eq 'x-gzip' || $enc eq 'deflate') {
        croak "QuantaStor API call '$method' returned unsupported Content-Encoding '$enc'";
    }
    my $z = IO::Uncompress::AnyInflate->new(
        \$data,
        Transparent => 0,
        MultiStream => 0,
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
    croak "QuantaStor API call '$method' returned trailing data after '$enc' body"
        if length $z->trailingData;
    return $out;
}

sub _normalize_list {
    my ($result, $method) = @_;
    if (($method // '') eq 'storageVolumeEnum') {
        croak "APIClient: invalid volume from '$method'"
            if ref $result eq 'ARRAY' && grep { ref $_ ne 'HASH' } @$result;
    } else {
        return [] unless defined $result;
    }
    return $result   if ref $result eq 'ARRAY';
    return [$result] if ref $result eq 'HASH';
    my $ctx = defined $method ? " from '$method'" : '';
    croak "APIClient: unexpected response type$ctx (expected array or object)";
}

sub _resolve_pool_uuid {
    my ($self) = @_;
    return undef unless defined $self->{pool_id} && length $self->{pool_id};

    (my $raw = $self->{pool_id}) =~ s/^qs-(?=[0-9a-fA-F]{4,}(?:-[0-9a-fA-F]{4,}){3,4}$)//;
    return $raw if $raw =~ $UUID_RE;

    return $self->pool_uuid($raw);
}

sub _pool_key {
    my ($self, $raw) = @_;
    return join("\0", $$, $self->{host}, $self->{port}, $self->{ssl_verify},
        $self->{ca_cert} // '', sha256_hex($self->{_auth_header}), $raw);
}

# Only identity is reusable. Capacity and activation checks always call pool_get.
sub pool_uuid {
    my ($self, $raw) = @_;
    croak "pool_uuid: pool_id is required" unless defined $raw && length $raw;
    my $key = $self->_pool_key($raw);
    if (my $ent = $POOL_UUID_CACHE{$key}) {
        my $age = $self->{_time}->() - $ent->{ts};
        return $ent->{uuid} if $age >= 0 && $age < $POOL_UUID_TTL;
    }
    my $pool = $self->pool_get($raw);
    croak "APIClient: pool_get('$raw') returned no pool id"
        unless ref $pool eq 'HASH' && defined $pool->{id} && length $pool->{id};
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
    my $key = $self->_pool_key($pool_id);
    delete $POOL_UUID_CACHE{$key};
    delete $self->{_paths};
    my $pool = $self->_get('storagePoolGet', storagePool => $pool_id);
    if (ref $pool eq 'HASH' && defined $pool->{id} && length $pool->{id}) {
        %POOL_UUID_CACHE = () if keys(%POOL_UUID_CACHE) >= 256;
        $POOL_UUID_CACHE{$key} = { uuid => $pool->{id}, ts => $self->{_time}->() };
    }
    return $pool;
}

=head2 pool_enum()

Returns an arrayref of all storage pool objects visible on this appliance.

=cut

sub pool_enum {
    my ($self) = @_;
    return _normalize_list($self->_get('storagePoolEnum'), 'storagePoolEnum');
}

# ---------------------------------------------------------------------------
# Volume operations
# ---------------------------------------------------------------------------

=head2 volume_enum($vol_list, %opts)

List volumes, optionally requesting names or UUIDs in batches of 50. If a
reply includes an unrequested volume, retry unscoped unless C<no_fallback>
is set, in which case raise an error. Callers must filter by pool and identity.

=cut

sub volume_enum {
    my ($self, $vol_list, %opts) = @_;
    my $method = 'storageVolumeEnum';
    return [] if defined $vol_list && !@$vol_list;

    my @pending = $vol_list ? @$vol_list : ();
    my (@vols, %seen);
    do {
        my @batch = splice @pending, 0, 50;
        my $result = @batch ? $self->_get($method, storageVolumeList => join(',', @batch))
                            : $self->_get($method);
        my %wanted = map { lc($_) => 1 } @batch;
        for my $vol (@{ _normalize_list($result, $method) }) {
            # An extra row does not prove the reply contains the full grid.
            my $id = lc($vol->{id} // '');
            if (@batch && !$wanted{$id} && !$wanted{lc($vol->{name} // '')}) {
                croak "QuantaStor API call '$method' returned an unexpected volume outside storageVolumeList"
                    if $opts{no_fallback};
                return $self->volume_enum();
            }
            # Never let row order decide whether a rollback is safe.
            if (my $prior = $seen{$id}) {
                croak "volume_enum: conflicting snapshot metadata for volume '$id'"
                    if lc($prior->{snapshotParent} // '') ne lc($vol->{snapshotParent} // '')
                    || ($prior->{isSnapshot} // '') ne ($vol->{isSnapshot} // '')
                    || ($prior->{createdTimeStamp} // '') ne ($vol->{createdTimeStamp} // '');
                next if @batch;
            }
            $seen{$id} = $vol if length $id;
            push @vols, $vol;
        }
    } while (@pending);
    return \@vols;
}

# Cache only path inputs, never a complete volume for an ACL or mutation.
# Keep the cache on the client so changing credentials or storage settings
# also discards every cached target.
sub remember_path {
    my ($self, $name, $vol) = @_;
    my $cache = $self->{_paths} //= {};
    delete $cache->{$name};
    return unless $vol && ($vol->{iqn} || $vol->{deviceDescriptor});
    %$cache = () if keys(%$cache) >= 2048;
    $cache->{$name} = {
        ts => $self->{_time}->(), pid => $$,
        vol => { map { $_ => $vol->{$_} } qw(id name iqn deviceDescriptor) },
    };
}

sub volume_for_path {
    my ($self, $name, %opts) = @_;
    if (my $ent = $self->{_paths}{$name}) {
        my $age = $self->{_time}->() - $ent->{ts};
        my $vol = $ent->{vol};
        return $vol if $ent->{pid} == $$ && $age >= 0 && $age < 10
            && (!$opts{need_iqn} || $vol->{iqn})
            && (!$opts{need_wwid} || ($vol->{deviceDescriptor} // '') =~ /^[0-9a-fA-F]{24}$/);
    }
    my $vol = $self->volume_get_or_undef($name);
    $self->remember_path($name, $vol);
    return $vol;
}

=head2 volume_get($name_or_uuid)

Returns a single volume object. Dies if the volume does not exist or belongs
to a different storage pool when C<pool_id> is configured.

=cut

sub volume_get {
    my ($self, $vol) = @_;
    croak "volume_get: vol is required" unless defined $vol && length $vol;

    delete $self->{_paths}{$vol};
    my $result = eval { $self->_get('storageVolumeGet', storageVolume => $vol) };
    if (!$@) {
        # Enforce pool isolation whenever pool_id is configured: prevents
        # cross-pool volume attachment or destruction when a volume name
        # exists only in another pool on the same appliance.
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
        die $@ if $@ =~ /\AQuantaStor API (?:error in|call) 'storagePoolGet'/
               || $@ =~ /\A(?:APIClient: pool_get\(|pool_get:)/;
        return undef if $self->volume_not_found($@);
        die $@;
    }
    return $result;
}

# An explicit appliance error code takes precedence over generic wording.
# Older responses may only include the text.
sub volume_not_found {
    my ($self, $err) = @_;
    return $1 eq '5' if $err =~ /\berr=(\d+)\b/i;
    return $err =~ /could not be found/i;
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

=head2 volume_acl_enum($vol)

Returns an arrayref of ACL rows for a volume identified by name or UUID.

=cut

sub volume_acl_enum {
    my ($self, $vol) = @_;
    croak "volume_acl_enum: vol is required" unless defined $vol && length $vol;

    my $result = $self->_get('storageVolumeAclEnum', storageVolume => $vol);
    $result = [$result] if ref $result eq 'HASH';
    return $result // [];
}

=head2 volume_acl_add($vol_id, $host_iqn)

Grants the host identified by C<$host_iqn> access to volume C<$vol_id>.

=cut

sub volume_acl_add {
    my ($self, $vol_id, $host_iqn, $retry_http) = @_;
    croak "volume_acl_add: vol_id is required"   unless defined $vol_id   && length $vol_id;
    croak "volume_acl_add: host_iqn is required" unless defined $host_iqn && length $host_iqn;

    return $self->_get_once('storageVolumeAclAddRemoveEx', $retry_http,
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

=head2 session_enum($volume)

Returns the sessions for a volume name or UUID as an arrayref.
Use the UUID when different pools may contain the same name.
An empty list means QuantaStor reported no sessions. API errors propagate.

=cut

sub session_enum {
    my ($self, $volume, %opts) = @_;
    croak "session_enum: volume name or UUID is required" unless defined $volume && length $volume;

    # The polling loop owns its retry budget. Nested transport retries could
    # otherwise start another request after the deadline.
    my $result = $opts{single_attempt}
        ? $self->_get_once('sessionEnum', undef, storageVolume => $volume)
        : $self->_get('sessionEnum', storageVolume => $volume);
    return _normalize_list($result, 'sessionEnum');
}

=head2 wait_for_session_gone($volume, $max_wait, \$poll_error, $name)

Polls C<session_enum> by volume name or UUID until QuantaStor reports no
active sessions or C<$max_wait> seconds elapse. When polling by UUID, pass
C<$name> to include the volume name in the timeout warning. Returns 1 once
empty, 0 on timeout. If the last poll failed, the optional C<\$poll_error>
receives that error. The default wait is 200 seconds. Polls start one second
apart and back off to five seconds while cleanup is pending. If the last sleep
reaches the deadline, poll once more to check for logout during that sleep.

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
    my ($self, $volume, $max_wait, $poll_error, $name) = @_;
    $$poll_error = undef if $poll_error;
    croak "wait_for_session_gone: volume name or UUID is required"
        unless defined $volume && length $volume;
    $max_wait //= 200;   # must exceed QS's 180s session-manager cycle; see POD

    my @delays = (1, 1, 2, 2, 3);
    my $deadline = $self->{_time}->() + $max_wait;
    my $ua = $self->_ua;
    my $timeout = $ua->can('timeout') ? $ua->timeout : undef;
    my $floor = $max_wait < 5 ? $max_wait : 5;
    my ($last_err, $saw_sessions);

    # Limit both elapsed time (including slow API calls) and the number of
    # polls. A pool failover can temporarily hide a known volume (err=5).
    my $final_poll = 0;
    my $cap = $deadline - $self->{_time}->();
    for (my $poll = 0; $final_poll || ($poll < $max_wait && $cap > 0); $poll++) {
        # Keep a positive timeout near the deadline. LWP treats zero as unlimited.
        $cap = $floor if $cap < $floor;
        my $limit = defined $timeout && ($timeout <= 0 || $cap < $timeout);
        $ua->timeout($cap) if $limit;
        my $sessions = eval { $self->session_enum($volume, single_attempt => 1) };
        my $err = $@;
        $ua->timeout($timeout) if $limit;
        if ($err) {
            die $err if $err =~ $TASK_ABORT || $err =~ /\berr=26\b/i;
            $last_err = $err;
        } elsif (ref $sessions eq 'ARRAY') {
            $last_err = undef;
            # An in-flight poll can confirm logout even if it finishes late.
            return 1 unless @$sessions;
            $saw_sessions = 1;
        }

        last if $final_poll;
        my $remaining = $deadline - $self->{_time}->();
        last if $remaining <= 0;
        my $delay = shift(@delays) // 5;
        $final_poll = $remaining <= $delay;
        $self->{_sleep}->($final_poll ? $remaining : $delay);
        # Use the same clock sample for the final poll and its timeout.
        $cap = $deadline - $self->{_time}->();
        $final_poll = 1 if $cap <= 0;
    }

    chomp $last_err if defined $last_err;
    if ($poll_error && defined $last_err) {
        $$poll_error = ($saw_sessions ? 'sessions seen earlier; last poll failed: ' : '') . $last_err;
    }
    my $label = defined $name ? "'$name' ($volume)" : "'$volume'";
    $self->{logger}->(warning =>
        "APIClient: timeout waiting for QuantaStor sessions to clear on $label"
        . (defined $last_err ? " (last error: $last_err)" : ''));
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
    if (!defined $host) {
        $self->{logger}->(info => "APIClient: registering new host '$hostname' ($iqn)");
        my $result = eval { $self->host_add($hostname, $iqn, %opts) };
        if (my $add_err = $@) {
            die $add_err if $add_err =~ $TASK_ABORT;
            # A concurrent activation may have registered the initiator.
            # Validate the winner just like a host found on the first read.
            $host = eval { $self->host_get($iqn) };
            die $@ if $@ =~ $TASK_ABORT;
            die $add_err unless ref $host eq 'HASH' && $host->{id};
        } else {
            # hostAdd returns { obj => { id => ..., ... }, task => ... }
            $host = (ref $result eq 'HASH' && $result->{obj}) ? $result->{obj} : $result;
            croak "host_add response missing 'id'" unless ref $host eq 'HASH' && $host->{id};
        }
    } else {
        croak "host_get response missing 'id'" unless ref $host eq 'HASH' && $host->{id};
        $self->{logger}->(debug => "APIClient: host '$iqn' already registered (id=$host->{id})");
    }
    my $host_id = $host->{id};

    # Another node's plugin registered this IQN: sharing one host entry breaks
    # both nodes' sessions. Admin-named hosts (no '-pve' suffix) are left alone.
    if (($host->{name} // '') =~ /-pve$/ && $host->{name} ne $hostname) {
        my $where = defined $opts{storeid} ? "QuantaStor storage '$opts{storeid}'" : 'QuantaStor';
        my $what = $opts{initiator_label} // 'initiator';
        my $msg = "$where: this node's $what $iqn is "
          . "already registered on QuantaStor as host '$host->{name}', not '$hostname'. "
          . "Nodes that share an initiator name disrupt each other's storage access; see "
          . "'Storage only works on one cluster at a time' in the troubleshooting guide. ";
        # Several initiators: a node with the same hostname shares it; renaming would take it from that node.
        $msg .= @{ $host->{initiatorPortList} // [] } > 1
          ? "That host also has other initiators, so another node with this node's old "
            . "hostname uses it. Remove this node's initiator name from it: "
            . "qs host-initiator-remove --host=$host->{name} --iqn=$iqn\n"
          : "If this node was renamed, rename the host on QuantaStor: "
            . "qs host-modify --host=$host->{name} --hostname=$hostname\n";
        die $msg;
    }

    my %known_inits;
    if (ref $host->{initiatorPortList} eq 'ARRAY') {
        for my $p (@{ $host->{initiatorPortList} }) {
            my $val = ref $p eq 'HASH' ? ($p->{iqn} // $p->{name} // $p->{wwpn}) : $p;
            $known_inits{lc $val} = 1 if defined $val && length $val;
        }
    }

    for my $init (@extra) {
        next if $known_inits{lc $init};
        # hostGet resolves any registered initiator, so a hit means it is
        # already attached to some host; only add the ones QuantaStor lacks.
        my $existing = $self->host_get($init);
        if (defined $existing) {
            if (defined $existing->{id} && $existing->{id} ne $host_id) {
                $self->{logger}->(warning =>
                    "APIClient: initiator '$init' is already attached to a different host "
                    . "('$existing->{name}', id=$existing->{id}) rather than '$hostname'");
            }
            next;
        }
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
