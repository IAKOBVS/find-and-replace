#!/bin/sh
# F5: far_compile rejects/mis-checks a literal \1 in REPLACE (template "\\1").
set -u
DIR=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
PROG=${PROG:-$DIR/find-and-replace}
TD=$(mktemp -d "${TMPDIR:-/tmp}/far-repro-f5.XXXXXX") || exit 2
trap 'rm -rf "$TD"' EXIT HUP INT TERM

printf '%s\n' '--- no capture group: pattern foo, replace \\1 ---'
printf 'foo\n' | "$PROG" foo '\\1' -R -E >"$TD/out1" 2>"$TD/err1"
rc1=$?
printf 'exit=%s stdout=' "$rc1"; od -An -c "$TD/out1"
printf 'stderr: '; cat "$TD/err1"

printf '%s\n' '--- one capture group: pattern (foo), replace \\1 ---'
printf 'foo\n' | "$PROG" '(foo)' '\\1' -R -E >"$TD/out2" 2>"$TD/err2"
rc2=$?
printf 'exit=%s stdout=' "$rc2"; od -An -c "$TD/out2"
printf 'stderr: '; cat "$TD/err2"

if [ "$rc1" -ne 0 ] && grep -q 'backreference' "$TD/err1"; then
	printf '%s\n' 'REPRODUCED: literal \1 rejected when the pattern has no group'
	printf '%s\n' '            (with a group it is accepted but treated as group 1, not literal \1)'
	exit 0
fi
printf '%s\n' 'NOT REPRODUCED'
exit 1
