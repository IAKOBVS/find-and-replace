#!/bin/sh
# F2: in-place edit without a backup suffix loses the original file mode.
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
PROG=${PROG:-$DIR/find-and-replace}
TD=$(mktemp -d "${TMPDIR:-/tmp}/far-repro-f2.XXXXXX") || exit 2
trap 'rm -rf "$TD"' EXIT HUP INT TERM

f=$TD/f
printf 'hello world\n' > "$f"
chmod 0644 "$f"
chmod g+s "$f" 2>/dev/null || true

before=$(stat -c '%a' "$f")
"$PROG" hello hi -i "$f" </dev/null
rc=$?
after=$(stat -c '%a' "$f")

printf 'mode before=%s after=%s exit=%s\n' "$before" "$after" "$rc"
printf 'content after: '; cat "$f"

if [ "$before" != 600 ] && [ "$after" = 600 ]; then
	printf '%s\n' 'REPRODUCED: -i (no suffix) rewrote the file as 0600, dropping mode/group/setgid'
	exit 0
fi
printf '%s\n' 'NOT REPRODUCED'
exit 1
