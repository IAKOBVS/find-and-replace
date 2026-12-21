#!/bin/sh
# F24: a buffer containing only "\n" loses the newline in regex mode.
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
PROG=${PROG:-$DIR/find-and-replace}
TD=$(mktemp -d "${TMPDIR:-/tmp}/far-repro-f24.XXXXXX") || exit 2
trap 'rm -rf "$TD"' EXIT HUP INT TERM

run() {
	label=$1; data=$2
	printf '%b' "$data" > "$TD/in"
	"$PROG" x y -R -E < "$TD/in" > "$TD/out" 2> "$TD/err"
	rc=$?
	in_sz=$(wc -c < "$TD/in")
	out_sz=$(wc -c < "$TD/out")
	printf '%s: input bytes=%s output bytes=%s exit=%s output=' "$label" "$in_sz" "$out_sz" "$rc"
	od -An -c "$TD/out"
}

run 'input "\n"      ' '\n'
run 'input "a\n"     ' 'a\n'

printf '\n'
printf '%s\n' 'Expected: a no-match regex run preserves every input byte.'
printf '%s\n' 'Actual:   the sole newline disappears when the result is empty.'

printf '%b' '\n' > "$TD/in"
"$PROG" x y -R -E < "$TD/in" > "$TD/out" 2>/dev/null
if [ "$(wc -c < "$TD/out")" -eq 0 ]; then
	printf '%s\n' 'REPRODUCED: "\n" in -> empty out'
	exit 0
fi
printf '%s\n' 'NOT REPRODUCED'
exit 1
