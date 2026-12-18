package PVE::Storage::QuantaStor::TaskAbort;

use strict;
use warnings;
use Exporter 'import';

our @EXPORT_OK = qw($TASK_ABORT);

# PVE::Cmd wraps exceptions from the caller's signal handlers. Keep the
# match anchored so appliance messages quoting the same text don't qualify.
our $TASK_ABORT = qr/\A(?:command '[^\r\n]+' failed: )?(?:received interrupt|interrupted by signal|'[^'\r\n]+'-locked command timed out)\b/;

1;
