#!/bin/sh
# Run all benchmarks and print results.
# Usage: ./bench/run.sh [bench_name]
# Without arguments, runs all benchmarks. With a name, runs only that one.

DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR" || exit 1

BENCHES="bench_grep_counter bench_match_pushback bench_fwrite bench_grep_collect bench_confirm_scan bench_process_buffer bench_terminal bench_unescape bench_poll bench_grep_render_offset"

if [ ! -f bench_grep_counter ] || [ common.h -nt bench_grep_counter ]; then
	echo "Building benchmarks..."
	python3 ../build.py bench-build || exit 1
fi

run_one() {
	bench="$1"
	if [ ! -f "$bench" ]; then
		echo "Error: $bench not found. Run 'python3 ../build.py bench-build' first."
		return 1
	fi
	echo ""
	echo "══════════════════════════════════════════════════════"
	echo "  $bench"
	echo "══════════════════════════════════════════════════════"
	./"$bench"
	echo ""
}

if [ -n "$1" ]; then
	run_one "bench_$1"
else
	for b in $BENCHES; do
		run_one "$b"
	done

	echo "══════════════════════════════════════════════════════"
	echo "All benchmarks complete."
fi
