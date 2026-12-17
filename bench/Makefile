# SPDX-License-Identifier: MIT
# Benchmarks for find-and-replace hot paths.

CC      ?= cc
CFLAGS  ?= -march=native -O2 -Wall -Wextra -Wpedantic
LDFLAGS ?=
BENCHES  = bench_grep_counter bench_match_pushback bench_fwrite \
           bench_grep_collect bench_confirm_scan bench_process_buffer \
           bench_terminal bench_unescape bench_poll bench_grep_render_offset

all: $(BENCHES)

bench_%: bench_%.c common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) -lm

bench_poll: bench_poll.c common.h ../include/spsc.h ../src/spsc.c
	$(CC) $(CFLAGS) -I../include -o $@ bench_poll.c ../src/spsc.c $(LDFLAGS) -lm

clean:
	rm -f $(BENCHES)

.PHONY: all clean
