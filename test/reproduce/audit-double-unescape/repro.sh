#!/bin/sh
# Exit 0 when the bug reproduces, 1 when it does not.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../.." && pwd)
PROG=${PROG:-$root/find-and-replace}
case $PROG in
/*) ;;
*) PROG=$(CDPATH= cd -- "$(dirname -- "$PROG")" && pwd)/$(basename -- "$PROG") ;;
esac
command -v script >/dev/null 2>&1 || { echo "SKIP: util-linux script(1) not found"; exit 1; }
tmp=$(mktemp -d /tmp/opencode/double-unescape.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
printf 'foo\\bar\n' > "$tmp/file"
printf '#!/bin/sh\nexec %s %s X -i -c %s\n' "$PROG" "'foo\\\\bar'" "$tmp/file" > "$tmp/cmd.sh"
chmod +x "$tmp/cmd.sh"
{ sleep 0.3; printf '\ry'; sleep 1; } | script -qec "$tmp/cmd.sh" /dev/null > "$tmp/out" 2>&1 || true
stats=$(grep -a 'Stats:' "$tmp/out" | tr -d '\r' | sed 's/\x1b\[[0-9;]*[A-Za-z]//g' | sed 's/^ *//' || true)
echo "TUI: ${stats:-<no stats line>}"
echo "file after session: $(od -An -c "$tmp/file" | tr -s ' ')"
if grep -q '^foo' "$tmp/file"; then
	echo "REPRODUCED: FIND 'foo\\\\bar' matched nothing and the file was left unchanged"
	exit 0
fi
echo "NOT REPRODUCED: the file was rewritten"
exit 1
