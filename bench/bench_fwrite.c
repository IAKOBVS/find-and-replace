/* SPDX-License-Identifier: MIT */
/* Benchmark: fragmented fwrite vs buffered fwrite.
 *
 * Tests the cost of many small fwrite calls per line (the current
 * confirm preview approach) vs accumulating a full line into a
 * stack buffer and writing once. Also tests grep_print_line
 * output patterns. */

#include "common.h"

#define COLOR_RED   "\x1b[31m"
#define COLOR_GREEN "\x1b[32m"
#define COLOR_RESET "\x1b[0m"

/* Simulate current approach: many small fwrite calls per line. */
static void
print_line_fragmented(FILE *fp, int line_num, const char *content, size_t content_len, int is_add)
{
	const char *color = is_add ? COLOR_GREEN : COLOR_RED;
	const char prefix = is_add ? '+' : '-';
	/* 9 separate write calls */
	fwrite(color, 1, 5, fp);
	fwrite("file.c:", 1, 7, fp);
	/* Inline decimal conversion for line number */
	char numbuf[16];
	int n = snprintf(numbuf, sizeof(numbuf), "%d", line_num);
	fwrite(numbuf, 1, (size_t)n, fp);
	fwrite(":", 1, 1, fp);
	fwrite(&prefix, 1, 1, fp);
	fwrite(content, 1, content_len, fp);
	fwrite(COLOR_RESET, 1, 4, fp);
	fwrite("\n", 1, 1, fp);
}

/* Optimized approach: accumulate into stack buffer, write once. */
static void
print_line_buffered(FILE *fp, int line_num, const char *content, size_t content_len, int is_add)
{
	char buf[4096];
	size_t off = 0;
	const char *color = is_add ? COLOR_GREEN : COLOR_RED;
	const char prefix = is_add ? '+' : '-';

	memcpy(buf + off, color, 5); off += 5;
	memcpy(buf + off, "file.c:", 7); off += 7;
	int n = snprintf(buf + off, sizeof(buf) - off, "%d:", line_num);
	off += (size_t)n;
	buf[off++] = prefix;
	if (content_len > sizeof(buf) - off - 5)
		content_len = sizeof(buf) - off - 5;
	memcpy(buf + off, content, content_len); off += content_len;
	memcpy(buf + off, COLOR_RESET, 4); off += 4;
	buf[off++] = '\n';
	fwrite(buf, 1, off, fp);
}

int
main(void)
{
	printf("=== Benchmark: fragmented vs buffered fwrite ===\n\n");

	const int N_LINES = 10000;
	const size_t LINE_CONTENT_LEN = 60;
	char *content = (char *)malloc(LINE_CONTENT_LEN);
	memset(content, 'x', LINE_CONTENT_LEN);

	/* Redirect to /dev/null for pure I/O measurement */
	FILE *fp = fopen("/dev/null", "wb");
	if (!fp) { perror("fopen"); return 1; }

	/* --- Fragmented (current) --- */
	BENCH_BEGIN("Fragmented fwrite (9 calls/line, 10K lines)");
	BENCH_RUN(100, {
		for (int i = 0; i < N_LINES; ++i)
			print_line_fragmented(fp, i + 1, content, LINE_CONTENT_LEN, i % 2);
	})
	BENCH_END();

	/* --- Buffered (optimized) --- */
	BENCH_BEGIN("Buffered fwrite (1 call/line, 10K lines)");
	BENCH_RUN(100, {
		for (int i = 0; i < N_LINES; ++i)
			print_line_buffered(fp, i + 1, content, LINE_CONTENT_LEN, i % 2);
	})
	BENCH_END();

	/* --- With ANSI terminal escape sequences to real stdout (skip) --- */
	printf("\n  --- Large lines (200 bytes content) ---\n");
	const size_t BIG_LINE = 200;
	free(content);
	content = (char *)malloc(BIG_LINE);
	memset(content, 'x', BIG_LINE);

	BENCH_BEGIN("Fragmented fwrite (big lines)");
	BENCH_RUN(100, {
		for (int i = 0; i < N_LINES; ++i)
			print_line_fragmented(fp, i + 1, content, BIG_LINE, i % 2);
	})
	BENCH_END();

	BENCH_BEGIN("Buffered fwrite (big lines)");
	BENCH_RUN(100, {
		for (int i = 0; i < N_LINES; ++i)
			print_line_buffered(fp, i + 1, content, BIG_LINE, i % 2);
	})
	BENCH_END();

	fclose(fp);
	free(content);
	return 0;
}
