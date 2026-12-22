#!/bin/sh
# Exit 0 when the bug reproduces, 1 when it does not.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../.." && pwd)
PROG=${PROG:-$root/find-and-replace}
outdir=/tmp/opencode
mkdir -p "$outdir"
cc -std=gnu11 -Wall -Wextra -Werror -O0 "$dir/eof_spin.c" -o "$outdir/audit-eof-spin"
exec "$outdir/audit-eof-spin" "$PROG"
