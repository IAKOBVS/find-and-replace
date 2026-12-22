#!/bin/sh
# Exit 0 when the writev loop spins (zero-byte return), 1 when it does not.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../.." && pwd)
PROG=${PROG:-$root/find-and-replace}
outdir=${TMPDIR:-/tmp}/opencode
mkdir -p "$outdir"
cc -std=gnu11 -Wall -Wextra -Werror -O2 -shared -fPIC "$dir/writev_fault.c" -o "$outdir/audit-writev-spin.so" -ldl
work=$(mktemp -d "$outdir/audit-writev-spin.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
reset() { printf 'hello\n' > "$work/f"; }

reset
printf 'control (no preload): '
if "$PROG" hello world -i "$work/f" >/dev/null 2>&1; then
	echo "ok ($(cat "$work/f"))"
else
	echo "unexpected failure"
	exit 1
fi

reset
printf 'partial writev, second iovec len 0: '
set +e
timeout 5 env LD_PRELOAD="$outdir/audit-writev-spin.so" "$PROG" hello world -i "$work/f" >/dev/null 2>"$work/partial.err"
rc=$?
set -e
if [ "$rc" -eq 124 ]; then
	echo "HANG"
else
	echo "no hang (rc=$rc)"
	cat "$work/partial.err"
fi

reset
printf 'zero-byte writev, second iovec len 0: '
set +e
timeout 5 env LD_PRELOAD="$outdir/audit-writev-spin.so" WRITEV_FAULT_ZERO=1 "$PROG" hello world -i "$work/f" >/dev/null 2>"$work/zero.err"
rc=$?
set -e
if [ "$rc" -eq 124 ]; then
	echo "HANG (reproduced)"
	exit 0
fi
echo "no hang (rc=$rc)"
exit 1
