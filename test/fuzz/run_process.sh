#!/bin/sh
# Build and run the libFuzzer harness for the pure process.c core.
# Usage: run_process.sh [RUNS] [--coverage]
#   RUNS        number of libFuzzer runs (default 20000)
#   --coverage  build with --coverage and print process.c line/branch coverage
# Not wired into the default build or the default fuzz loop.
set -u

DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$DIR/../.." && pwd)
RUNS=20000
COV=0
for arg in "$@"; do
	case "$arg" in
		--coverage) COV=1 ;;
		*[!0-9]*) echo "usage: $0 [runs] [--coverage]" >&2; exit 2 ;;
		*) RUNS=$arg ;;
	esac
done

CC=${CC:-clang}
JSTRING_INC=${JSTRING_INC:-/usr/local/include}
OUT="$ROOT/test/build/fuzz"
OBJ="$OUT/obj"
CORPUS="$OUT/corpus"
mkdir -p "$OBJ" "$CORPUS" || exit 1

SUPPORT="io traverse terminal vim procfs grep_worker pipeline ui"
for f in $SUPPORT; do
	if [ ! -f "$OBJ/$f.o" ]; then
		"$CC" -g -O1 -fsanitize=fuzzer-no-link,address \
			-I"$ROOT/include" -I"$JSTRING_INC" \
			-c "$ROOT/src/$f.c" -o "$OBJ/$f.o" || exit 1
	fi
done
SUPPORT_OBJS=""
for f in $SUPPORT; do SUPPORT_OBJS="$SUPPORT_OBJS $OBJ/$f.o"; done

if [ "$COV" -eq 1 ]; then
	COVDIR="$OUT/cov"
	mkdir -p "$COVDIR" || exit 1
	"$CC" -g -O1 --coverage -fsanitize=fuzzer-no-link,address \
		-I"$ROOT/include" -I"$ROOT/test/include" -I"$JSTRING_INC" \
		-c "$DIR/process_fuzz.c" -o "$COVDIR/process_fuzz.o" || exit 1
	# shellcheck disable=SC2086
	"$CC" --coverage -fsanitize=fuzzer,address "$COVDIR/process_fuzz.o" $SUPPORT_OBJS \
		-L/usr/local/lib -ljstr -lpthread -o "$COVDIR/process_fuzz" || exit 1
	BIN="$COVDIR/process_fuzz"
	find "$COVDIR" -name '*.gcda' -delete
else
	"$CC" -g -O1 -fsanitize=fuzzer,address -fno-omit-frame-pointer \
		-I"$ROOT/include" -I"$ROOT/test/include" -I"$JSTRING_INC" \
		-c "$DIR/process_fuzz.c" -o "$OBJ/process_fuzz.o" || exit 1
	# shellcheck disable=SC2086
	"$CC" -fsanitize=fuzzer,address "$OBJ/process_fuzz.o" $SUPPORT_OBJS \
		-L/usr/local/lib -ljstr -lpthread -o "$OUT/process_fuzz" || exit 1
	BIN="$OUT/process_fuzz"
fi

cp "$DIR"/corpus/process/* "$CORPUS"/ 2>/dev/null
"$BIN" -runs="$RUNS" -max_len=256 "$CORPUS"
rc=$?

if [ "$COV" -eq 1 ]; then
	if command -v llvm-cov >/dev/null 2>&1; then
		GCOV="llvm-cov gcov"
	else
		GCOV=gcov
	fi
	(cd "$COVDIR" && $GCOV -b -c -o . process_fuzz.o 2>/dev/null |
		grep -A4 "^File 'src/process.c'")
fi
exit $rc
