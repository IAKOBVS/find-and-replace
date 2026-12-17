/* SPDX-License-Identifier: MIT */
/* Benchmark: grep_collect_file — line extraction + matching.
 *
 * Measures the cost of scanning a buffer line-by-line with memchr
 * for newlines and matching each line against a fixed string.
 * Compares the current per-line memchr approach with a single-pass
 * scan that counts newlines and matches in one traversal. */

#include "common.h"
#include <string.h>
#include <strings.h>

/* Current approach: extract each line with memchr, then scan for match. */
static size_t
grep_collect_naive(const char *buf, size_t buf_len,
                   const char *find, size_t find_len,
                   size_t *out_matches)
{
	size_t matches = 0;
	const char *p = buf;
	const char *end = buf + buf_len;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t line_len = (nl != NULL) ? (size_t)(nl - p) : (size_t)(end - p);
		/* Fixed-string match (simplified: just memmem) */
		if (line_len >= find_len) {
			const char *hit = memmem(p, line_len, find, find_len);
			if (hit != NULL)
				++matches;
		}
		if (nl == NULL)
			break;
		p = nl + 1;
	}
	*out_matches = matches;
	return matches;
}

/* Optimized: single-pass with memchr for newlines, accumulate match count. */
static size_t
grep_collect_singlepass(const char *buf, size_t buf_len,
                        const char *find, size_t find_len,
                        size_t *out_matches)
{
	size_t matches = 0;
	const char *end = buf + buf_len;
	/* Precompute: if find_len > buf_len, no matches possible. */
	if (find_len > buf_len) {
		*out_matches = 0;
		return 0;
	}
	/* Single pass: scan for matches directly with memmem. */
	const char *search_start = buf;
	while (search_start < end) {
		const char *hit = memmem(search_start, (size_t)(end - search_start), find, find_len);
		if (hit == NULL)
			break;
		++matches;
		search_start = hit + 1;
	}
	*out_matches = matches;
	return matches;
}

/* Benchmark: memchr for newlines only (measures line extraction cost). */
static size_t
count_lines_only(const char *buf, size_t buf_len)
{
	size_t lines = 0;
	const char *p = buf;
	const char *end = buf + buf_len;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		if (nl == NULL)
			break;
		++lines;
		p = nl + 1;
	}
	return lines;
}

/* Benchmark: match_memset — full 160-byte memset vs partial 16-byte. */
static void
bench_memset_full(char *dst, size_t n)
{
	for (size_t i = 0; i < n; ++i)
		memset(dst, 0, 160); /* full rm[10] zeroing */
}

static void
bench_memset_partial(char *dst, size_t n)
{
	for (size_t i = 0; i < n; ++i)
		memset(dst, 0, 16); /* just start/end */
}

int
main(void)
{
	printf("=== Benchmark: grep line scanning ===\n\n");

	const size_t N_LINES = 100000;
	const size_t LINE_LEN = 80;
	const size_t BUF_SIZE = N_LINES * LINE_LEN;
	char *buf = bench_gen_text(N_LINES, LINE_LEN, 0);
	const char *find = "xxxx"; /* appears in every line */
	const size_t find_len = strlen(find);
	size_t match_count;

	printf("  Buffer: %zu lines × %zu bytes = %.1f MB\n\n", N_LINES, LINE_LEN, (double)BUF_SIZE / 1e6);

	/* --- Line-by-line naive --- */
	BENCH_BEGIN("Naive: per-line memchr + memmem (100K lines)");
	BENCH_RUN(20, {
		grep_collect_naive(buf, BUF_SIZE, find, find_len, &match_count);
	})
	BENCH_END();

	/* --- Single-pass memmem --- */
	BENCH_BEGIN("Single-pass: memmem scan (100K lines)");
	BENCH_RUN(20, {
		grep_collect_singlepass(buf, BUF_SIZE, find, find_len, &match_count);
	})
	BENCH_END();

	/* --- Line extraction only --- */
	BENCH_BEGIN("Line extraction only (memchr for newlines)");
	BENCH_RUN(20, {
		volatile size_t n = count_lines_only(buf, BUF_SIZE);
		(void)n;
	})
	BENCH_END();

	/* --- memset benchmarks --- */
	printf("\n  --- match_pushback memset (4096 iterations) ---\n");
	const size_t N_MATCHES = 4096;
	char *match_buf = (char *)malloc(N_MATCHES * 176); /* 176 = sizeof(match_ty) */

	BENCH_BEGIN("Full memset (160 bytes × 4096)");
	BENCH_RUN(1000, {
		bench_memset_full(match_buf, N_MATCHES);
	})
	BENCH_END();

	BENCH_BEGIN("Partial memset (16 bytes × 4096)");
	BENCH_RUN(1000, {
		bench_memset_partial(match_buf, N_MATCHES);
	})
	BENCH_END();

	free(buf);
	free(match_buf);
	return 0;
}
