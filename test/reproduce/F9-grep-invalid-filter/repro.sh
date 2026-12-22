#!/bin/sh
# Exit 0 when the bug reproduces, 1 when it does not.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../.." && pwd)
PROG=${PROG:-$root/find-and-replace}
DRV=$root/test/build/support/pty_drive
[ -x "$DRV" ] || { echo "SKIP: $DRV not built (run python3 build.py build)"; exit 1; }
tmp=$(mktemp -d /tmp/opencode/f9-grep-filter.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
printf 'hit\n' > "$tmp/a.txt"
"$DRV" --prog "$PROG" --out "$tmp/out" --rc "$tmp/rc" --ready '-- [INSERT] --' \
	--phase 09 --phase 09@50 --phase 5b@50 --phase 03@400 -- hit x --grep -r "$tmp" >/dev/null 2>&1 || true
if sed 's/\x1b\[[0-9;]*[A-Za-z]//g' "$tmp/out" | grep -aq 'Invalid Include regex'; then
	echo "NOT REPRODUCED: the invalid Include regex was reported"
	exit 1
fi
echo "REPRODUCED: no error surfaced for the invalid Include regex"
exit 0
