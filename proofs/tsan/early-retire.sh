#!/bin/sh
# Runtime check for the RootFSM early-retire counterexample (grep TUI acks a
# selection before EOS). Drives the grep TUI through a pty with Enter arriving
# during the live scan, under a TSan-instrumented binary, and reports any
# ThreadSanitizer race in the root/drain path.
#
# Usage: proofs/tsan/early-retire.sh [ITERATIONS]
#   PROG  TSan-built find-and-replace (default: build-tsan/find-and-replace)
#   PDRV  pty driver (default: test/build/support/pty_drive)
# Exit: 0 no TSan report, 1 TSan report found, 2 setup error.
set -u
DIR=$(cd "$(dirname "$0")/../.." && pwd)
PROG=${PROG:-$DIR/build-tsan/find-and-replace}
PDRV=${PDRV:-$DIR/test/build/support/pty_drive}
N=${1:-5}

[ -x "$PROG" ] || { echo "missing TSan binary: $PROG" >&2; exit 2; }
[ -x "$PDRV" ] || { echo "missing pty driver: $PDRV" >&2; exit 2; }

TD=$(mktemp -d /tmp/far-early-retire.XXXXXX)
if [ "${KEEP:-0}" = 1 ]; then
	trap - EXIT
	echo "keeping: $TD"
else
	trap 'rm -rf "$TD"' EXIT
fi
mkdir -p "$TD/d1" "$TD/d2"
# Large files keep the live scan (and therefore the B/D drain) long after the
# first match is selectable, so RetireGrepSelect really lands mid-drain.
FILES=${FILES:-4}
LINES=${LINES:-10000000}
i=1
while [ "$i" -le "$FILES" ]; do
	awk -v n="$LINES" 'BEGIN { for (j = 1; j <= n; j++) print "hit line " j }' > "$TD/d1/f$i"
	i=$((i + 1))
done
i=1
while [ "$i" -le 2 ]; do
	awk 'BEGIN { for (j = 1; j <= 20; j++) print "hit line " j }' > "$TD/d2/f$i"
	i=$((i + 1))
done

races=0
run=1
while [ "$run" -le "$N" ]; do
	for scenario in single reuse; do
		if [ "$scenario" = single ]; then
			set -- --grep -r "$TD/d1"
		else
			set -- --grep -r "$TD/d1" "$TD/d2"
		fi
		out=$TD/out-$scenario-$run
		rcf=$TD/rc-$scenario-$run
		log=$TD/tsan-$scenario-$run
		t0=$(date +%s%N)
		TSAN_OPTIONS="halt_on_error=0:log_path=$log:exitcode=66" \
		timeout 60 "$PDRV" --prog "$PROG" --out "$out" --rc "$rcf" \
			--ready '-- [INSERT] --' --phase 0d@200 --phase 04@5000 --tail '' \
			-- hit x "$@" >/dev/null 2>&1
		trc=$?
		t1=$(date +%s%N)
		r=$(cat "$rcf" 2>/dev/null)
		hit=$(ls "$log".* 2>/dev/null | head -1)
		if [ -n "$hit" ] && grep -q "WARNING: ThreadSanitizer" "$hit"; then
			races=$((races + 1))
			echo "RACE  $scenario run $run (driver=$trc tool=$r, $(( (t1 - t0) / 1000000 )) ms): $hit"
			sed -n '/WARNING: ThreadSanitizer/,/^SUMMARY/p' "$hit" | head -40
		else
			echo "clean $scenario run $run (driver=$trc tool=$r, $(( (t1 - t0) / 1000000 )) ms)"
		fi
	done
	run=$((run + 1))
done

echo "---"
if [ "$races" -eq 0 ]; then
	echo "NO TSAN REPORT in $N x 2 runs"
	exit 0
fi
echo "$races TSan report(s)"
exit 1
