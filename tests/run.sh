#!/bin/sh
# Unified runner for the generated per-function integration groups.
# Runs groups in parallel (capped by FAR_SUITE_MAX_JOBS) and streams each
# group's PASS/FAIL result as it completes.

DIR="$(cd "$(dirname "$0")" && pwd)"
GROUP_LIST="$DIR/../test/build/integration/main $DIR/../test/build/integration/traverse $DIR/../test/build/integration/process $DIR/../test/build/integration/ui $DIR/../test/build/integration/io $DIR/../test/build/integration/pipeline $DIR/../test/build/integration/terminal $DIR/../test/build/integration/unit"

ncpu() { nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4; }
_cpu=$(ncpu)
SUITE_MAX_JOBS=${FAR_SUITE_MAX_JOBS:-$((_cpu > 4 ? 4 : _cpu))}
[ "$SUITE_MAX_JOBS" -ge 1 ] || SUITE_MAX_JOBS=1

fail=0
jobs=""
count=0
total=0
wait_groups() {
	for j in $jobs; do
		group=${j%:*}
		pid=${j#*:}
		name=${group##*/}
		if wait "$pid"; then
			printf '\033[32mPASS\033[0m %s\n' "$name"
		else
			printf '\033[31mFAIL\033[0m %s\n' "$name"
			fail=$((fail + 1))
		fi
	done
	jobs=""
	count=0
}

for group in $GROUP_LIST; do
	if [ "${group##*/}" = unit ] && [ "${FAR_SKIP_UNIT_SHELL:-0}" = 1 ]; then
		continue
	fi
	"$group" > /dev/null 2>&1 &
	jobs="$jobs $group:$!"
	count=$((count + 1))
	total=$((total + 1))
	if [ "$count" -ge "$SUITE_MAX_JOBS" ]; then
		wait_groups
	fi
done
[ "$count" -gt 0 ] && wait_groups

printf '\n=== %d groups passed, %d failed ===\n' $((total - fail)) "$fail"
exit $((fail > 0 ? 1 : 0))
