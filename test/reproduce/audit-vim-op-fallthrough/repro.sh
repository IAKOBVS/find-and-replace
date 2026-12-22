#!/bin/sh
# Exit 0 when the bug reproduces, 1 when it does not.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../.." && pwd)
outdir=/tmp/opencode
mkdir -p "$outdir"
cc -std=gnu11 -Wall -Wextra -Werror -O0 \
	-I "$root/include" -I /usr/local/include \
	"$dir/vim_op.c" "$root/src/vim.c" \
	-L /usr/local/lib -ljstr -o "$outdir/audit-vim-op"
exec "$outdir/audit-vim-op"
