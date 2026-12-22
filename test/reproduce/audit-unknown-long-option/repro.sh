#!/bin/sh
# Exit 0 when the bug reproduces, 1 when it does not.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../.." && pwd)
PROG=${PROG:-$root/find-and-replace}
tmp=$(mktemp -d /tmp/opencode/unknown-long.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
printf 'abc\n' > "$tmp/file"
set +e
out=$("$PROG" a b --bogus "$tmp/file" 2>"$tmp/err")
status=$?
set -e
printf 'exit=%d stdout=%s stderr=%s\n' "$status" "$out" "$(cat "$tmp/err")"
if [ "$status" -eq 0 ] && [ "$out" = "bbc" ]; then
	echo "REPRODUCED: --bogus was silently ignored and the file was still processed"
	exit 0
fi
echo "NOT REPRODUCED: the unknown option was rejected"
exit 1
