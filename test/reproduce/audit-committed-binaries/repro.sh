#!/bin/sh
# Exit 0 when the bug reproduces, 1 when it does not.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../.." && pwd)
found=""
count=0
for f in $(git -C "$root" ls-files); do
	case $f in
	tests/*)
		magic=$(od -An -tx1 -N4 "$root/$f" 2>/dev/null | tr -d ' \n' || true)
		if [ "$magic" = "7f454c46" ]; then
			found="$found  $f
"
			count=$((count + 1))
		fi
		;;
	esac
done
printf 'tracked ELF binaries: %d\n%s' "$count" "$found"
if [ "$count" -gt 0 ]; then
	echo "REPRODUCED: compiled binaries are committed and tracked in git"
	exit 0
fi
echo "NOT REPRODUCED: no tracked ELF binaries"
exit 1
