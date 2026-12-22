#!/bin/sh
# Exit 0 when the bug reproduces, 1 when it does not.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../.." && pwd)
PROG=${PROG:-$root/find-and-replace}
out=$(printf 'foo\n' | "$PROG" foo --grep || true)
printf 'output: %s\n' "$out"
if [ "$out" = "--grep" ]; then
	echo "REPRODUCED: '--grep' in the REPLACE position became the replacement instead of a flag"
	exit 0
fi
echo "NOT REPRODUCED: grep mode was entered"
exit 1
