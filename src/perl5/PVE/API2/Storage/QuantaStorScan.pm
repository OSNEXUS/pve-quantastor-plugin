package PVE::API2::Storage::Scan;

use strict;
use warnings;

use PVE::JSONSchema qw(get_standard_option);
use PVE::Storage::QuantaStor::APIClient;

# Register a pool-scan method into the existing Scan routing tree.
# This file is loaded via a 'require' appended to Scan.pm by our postinst.

__PACKAGE__->register_method({
    name        => 'quantastorscan',
    path        => 'quantastor',
    method      => 'POST',
    description => 'Scan a QuantaStor appliance and return the list of storage pools.',
    protected   => 1,
    proxyto     => 'node',
    permissions => {
        check => ['perm', '/storage', ['Datastore.Allocate']],
    },
    parameters => {
        additionalProperties => 0,
        properties => {
            node => get_standard_option('pve-node'),
            # Use APIClient's host validation for both scans and configured storage.
            api_host => {
                description => 'QuantaStor appliance hostname or IP.',
                type        => 'string',
            },
            api_port => {
                description => 'QuantaStor REST API port.',
                type        => 'integer',
                minimum     => 1,
                maximum     => 65535,
                optional    => 1,
                default     => 8153,
            },
            username => {
                description => 'API username.',
                type        => 'string',
                optional    => 1,
                default     => 'admin',
            },
            password => {
                description => 'API password.',
                type        => 'string',
            },
            ssl_verify => {
                description => 'Verify SSL certificate.',
                type        => 'boolean',
                optional    => 1,
                default     => 0,
            },
        },
    },
    returns => {
        type  => 'array',
        items => {
            type       => 'object',
            properties => {
                name   => { type => 'string', description => 'Pool name.' },
                id     => { type => 'string', description => 'Pool UUID.' },
                status => { type => 'string', description => 'Pool status.' },
            },
        },
    },
    code => sub {
        my ($param) = @_;

        my $client = PVE::Storage::QuantaStor::APIClient->new(
            host       => $param->{api_host},
            port       => $param->{api_port} // 8153,
            username   => $param->{username} // 'admin',
            password   => $param->{password},
            ssl_verify => $param->{ssl_verify} // 0,
            timeout    => 15,
            max_size   => 2 * 1024 * 1024,
        );

        my $pools = $client->pool_enum();

        my @result;
        for my $pool (@$pools) {
            next unless ref $pool eq 'HASH' && $pool->{isActive};
            next unless defined $pool->{name} && defined $pool->{id};
            push @result, {
                name   => "$pool->{name}",
                id     => "$pool->{id}",
                status => defined $pool->{status} ? "$pool->{status}" : 'ONLINE',
            };
        }

        return \@result;
    },
});

1;
