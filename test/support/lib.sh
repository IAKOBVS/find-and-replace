if [ -z "${PROG_DIR:-}" ]; then
	PROG_DIR="${FAR_TEST_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
fi
if [ -z "${PROG:-}" ]; then
	PROG="$PROG_DIR/find-and-replace"
fi
FAR_THREADS=${FAR_THREADS:-1}
export FAR_THREADS
PASS=0
FAIL=0

red()   { printf '\033[31m%s\033[0m\n' "$*"; }
green() { printf '\033[32m%s\033[0m\n' "$*"; }

td_root=$(mktemp -d)
trap 'rm -rf "$td_root"' EXIT

strip_ansi() {
	sed 's/\x1b\[[0-9;]*m//g'
}

MAX_JOBS=${FAR_MAX_JOBS:-64}
[ "$MAX_JOBS" -ge 1 ] || MAX_JOBS=1

report_result() {
	t="$1"
	r=$(cat "$td_root/$t/result" 2>/dev/null)
	case "$r" in
		PASS*) PASS=$((PASS+1)); green "PASS $t" ;;
		FAIL*) FAIL=$((FAIL+1)); red "FAIL $t (${r#FAIL: })" ;;
		*)     FAIL=$((FAIL+1)); red "FAIL $t (no result)" ;;
	esac
}

run_tests() {
	launched=""
	count=0
	for t in $1; do
		case " ${FAR_SKIP_TESTS:-} " in
		*" $t "*) printf 'SKIP %s (sanitizer-incompatible)\n' "$t"; continue ;;
		esac
		(
			mkdir -p "$td_root/$t"
			if ! "$t" "$td_root/$t"; then
				[ -s "$td_root/$t/result" ] || echo "FAIL: test exited with error" > "$td_root/$t/result"
			fi
			[ -s "$td_root/$t/result" ] || echo "FAIL: no result written" > "$td_root/$t/result"
		) &
		launched="$launched $t"
		count=$((count + 1))
		if [ "$count" -ge "$MAX_JOBS" ]; then
			wait_for_results "$launched"
			launched=""
			count=0
		fi
	done
	[ "$count" -gt 0 ] && wait_for_results "$launched"
}

wait_for_results() {
	left="$1"
	while [ -n "$left" ]; do
		rest=""
		for t in $left; do
			if [ -s "$td_root/$t/result" ]; then
				report_result "$t"
			else
				rest="$rest $t"
			fi
		done
		left="$rest"
		[ -n "$left" ] && sleep 0.05
	done
	wait
}

run_suite() {
	name="$1"
	TESTS="$2"
	PASS=0
	FAIL=0
	printf '\n=== %s ===\n\n' "$name"
	run_tests "$TESTS"
	printf '\n=== %s: %d passed, %d failed ===\n' "$name" "$PASS" "$FAIL"
	[ "$FAIL" -eq 0 ]
}
