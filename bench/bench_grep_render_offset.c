/* SPDX-License-Identifier: MIT */
#include "common.h"

#define N_LINES 1000000
#define VISIBLE_LINES 13
#define DEEP_SCROLL (N_LINES * 9 / 10)
#define ITERS 500

typedef struct {
	size_t line_num;
	size_t content_len;
} grep_line_sim;

typedef size_t (*render_fn)(const grep_line_sim *, size_t, FILE *);

static volatile size_t bench_sink;
static char render_data[80];

static size_t
render_count_only(const grep_line_sim *line, size_t idx, FILE *out)
{
	(void)out;
	return line->content_len + idx;
}

static size_t
render_devnull(const grep_line_sim *line, size_t idx, FILE *out)
{
	(void)line;
	(void)idx;
	bench_sink += fwrite(render_data, 1, sizeof render_data, out);
	return sizeof render_data;
}

static size_t
render_current(const grep_line_sim *lines, size_t n, size_t scroll,
               size_t visible, FILE *out, render_fn render)
{
	size_t printed = 0;
	size_t total = 0;
	const size_t vis_end = scroll + visible;
	for (size_t k = 0; k < n && printed < vis_end; ++k) {
		if (k < scroll)
			continue;
		total += render(&lines[k], k, out);
		printed++;
	}
	return total;
}

static size_t
render_bounded_from_zero(const grep_line_sim *lines, size_t n, size_t scroll,
                         size_t visible, FILE *out, render_fn render)
{
	size_t total = 0;
	const size_t vis_end = scroll + visible;
	for (size_t k = 0; k < n && k < vis_end; ++k) {
		if (k < scroll)
			continue;
		total += render(&lines[k], k, out);
	}
	return total;
}

static size_t
render_offset(const grep_line_sim *lines, size_t n, size_t scroll,
              size_t visible, FILE *out, render_fn render)
{
	size_t total = 0;
	const size_t vis_end = scroll + visible;
	for (size_t k = scroll; k < n && k < vis_end; ++k)
		total += render(&lines[k], k, out);
	return total;
}

int
main(void)
{
	grep_line_sim *lines = (grep_line_sim *)calloc(N_LINES, sizeof *lines);
	FILE *devnull = fopen("/dev/null", "w");
	if (!lines || !devnull) {
		perror("calloc/fopen");
		return 1;
	}

	for (size_t i = 0; i < N_LINES; ++i) {
		lines[i].line_num = i;
		lines[i].content_len = sizeof render_data;
	}
	char *gen = bench_gen_text(1, sizeof render_data, 0);
	memcpy(render_data, gen, sizeof render_data);
	free(gen);

	printf("=== Benchmark: grep TUI visible-window iteration ===\n");
	printf("  Matches: %d, visible lines: %d, deep scroll: %d\n\n",
	       N_LINES, VISIBLE_LINES, DEEP_SCROLL);

	printf("\n  --- Index walk only ---\n");
	BENCH_BEGIN("Old: iterate from 0 with bad end bound");
	BENCH_RUN(ITERS, {
		bench_sink = render_current(lines, N_LINES, DEEP_SCROLL,
		                            VISIBLE_LINES, NULL, render_count_only);
	})
	BENCH_END();
	BENCH_BEGIN("Fixed: iterate from 0 with corrected end bound");
	BENCH_RUN(ITERS, {
		bench_sink = render_bounded_from_zero(lines, N_LINES, DEEP_SCROLL,
		                                      VISIBLE_LINES, NULL, render_count_only);
	})
	BENCH_END();
	BENCH_BEGIN("Offset: iterate from scroll_offset only");
	BENCH_RUN(ITERS, {
		bench_sink = render_offset(lines, N_LINES, DEEP_SCROLL,
		                           VISIBLE_LINES, NULL, render_count_only);
	})
	BENCH_END();

	printf("\n  --- Render 13 lines to /dev/null ---\n");
	BENCH_BEGIN("Old: iterate from 0 with bad end bound");
	BENCH_RUN(ITERS, {
		bench_sink = render_current(lines, N_LINES, DEEP_SCROLL,
		                            VISIBLE_LINES, devnull, render_devnull);
	})
	BENCH_END();
	BENCH_BEGIN("Fixed: iterate from 0 with corrected end bound");
	BENCH_RUN(ITERS, {
		bench_sink = render_bounded_from_zero(lines, N_LINES, DEEP_SCROLL,
		                                      VISIBLE_LINES, devnull, render_devnull);
	})
	BENCH_END();
	BENCH_BEGIN("Offset: iterate from scroll_offset only");
	BENCH_RUN(ITERS, {
		bench_sink = render_offset(lines, N_LINES, DEEP_SCROLL,
		                           VISIBLE_LINES, devnull, render_devnull);
	})
	BENCH_END();

	printf("\n  --- Near top (scroll=0, control case) ---\n");
	BENCH_BEGIN("Fixed: iterate from 0");
	BENCH_RUN(ITERS, {
		bench_sink = render_current(lines, N_LINES, 0,
		                            VISIBLE_LINES, NULL, render_count_only);
	})
	BENCH_END();
	BENCH_BEGIN("Offset: iterate from scroll_offset");
	BENCH_RUN(ITERS, {
		bench_sink = render_offset(lines, N_LINES, 0,
		                           VISIBLE_LINES, NULL, render_count_only);
	})
	BENCH_END();

	fclose(devnull);
	free(lines);
	return 0;
}
