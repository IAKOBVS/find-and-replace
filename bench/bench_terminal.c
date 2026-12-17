/* SPDX-License-Identifier: MIT */
/* Benchmark: terminal ioctl vs SIGWINCH caching.
 *
 * Measures the cost of repeated ioctl(TIOCGWINSZ) calls on multiple
 * file descriptors (the current approach) vs a cached value with
 * signal-based invalidation. */

#include "common.h"
#include <sys/ioctl.h>
#include <unistd.h>
#include <signal.h>

static volatile sig_atomic_t term_changed = 0;

static void
handle_sigwinch(int sig)
{
	(void)sig;
	term_changed = 1;
}

static void
get_terminal_size_naive(int *rows, int *cols)
{
	struct winsize ws;
	if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
		*rows = ws.ws_row;
		*cols = ws.ws_col;
		return;
	}
	if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0) {
		*rows = ws.ws_row;
		*cols = ws.ws_col;
		return;
	}
	if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0) {
		*rows = ws.ws_row;
		*cols = ws.ws_col;
		return;
	}
	*rows = 24;
	*cols = 80;
}

static int cached_rows = 24;
static int cached_cols = 80;

static void
get_terminal_size_cached(int *rows, int *cols)
{
	if (term_changed) {
		struct winsize ws;
		if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
			cached_rows = ws.ws_row;
			cached_cols = ws.ws_col;
		}
		term_changed = 0;
	}
	*rows = cached_rows;
	*cols = cached_cols;
}

int
main(void)
{
	printf("=== Benchmark: terminal size ioctl ===\n\n");

	/* Install SIGWINCH handler */
	signal(SIGWINCH, handle_sigwinch);

	int rows, cols;

	/* --- Naive: ioctl on 3 fds per call --- */
	BENCH_BEGIN("Naive: ioctl × 3 fds (100K calls)");
	BENCH_RUN(100, {
		for (int i = 0; i < 100000; ++i)
			get_terminal_size_naive(&rows, &cols);
	})
	BENCH_END();

	/* --- Cached: check flag, no ioctl --- */
	BENCH_BEGIN("Cached: no ioctl (100K calls)");
	BENCH_RUN(100, {
		for (int i = 0; i < 100000; ++i)
			get_terminal_size_cached(&rows, &cols);
	})
	BENCH_END();

	/* --- Cached with simulated resize (every 10K calls) --- */
	BENCH_BEGIN("Cached with resize every 10K calls");
	BENCH_RUN(100, {
		for (int i = 0; i < 100000; ++i) {
			if (i % 10000 == 0)
				term_changed = 1;
			get_terminal_size_cached(&rows, &cols);
		}
	})
	BENCH_END();

	(void)rows;
	(void)cols;
	return 0;
}
