/* SPDX-License-Identifier: MIT */
/* Benchmark: confirm_scan — fixed-string and regex matching on buffers.
 *
 * Measures the cost of scanning a file buffer for matches, building
 * replacement buffers, and counting newlines per block. Tests both
 * fixed-string (Two-Way) and regex (POSIX regexec) paths. */

#include "common.h"
#include <stdint.h>
#include <string.h>
#include <regex.h>

/* Simulate fixed-string scan: memmem in a loop (like confirm_scan_fixed_matches). */
static size_t
scan_fixed(const char *buf, size_t buf_len, const char *find, size_t find_len, size_t budget)
{
	size_t matches = 0;
	for (size_t off = 0; off < buf_len && matches < budget;) {
		const char *hit = (const char *)memmem(buf + off, buf_len - off, find, find_len);
		if (hit == NULL)
			break;
		off = (size_t)(hit - buf) + find_len;
		++matches;
	}
	return matches;
}

/* Simulate regex scan: regexec per match (like confirm_scan_regex_matches). */
static size_t
scan_regex(const char *buf, size_t buf_len, const regex_t *re, size_t budget)
{
	size_t matches = 0;
	size_t off = 0;
	int prev_zero = 1;
	while (matches < budget) {
		int matched_at_end = (off == buf_len);
		if (matched_at_end) {
			if (!prev_zero)
				break;
		} else if (off > buf_len) {
			break;
		}
		regmatch_t rm[10];
		int ret = regexec(re, buf + off, 10, rm, 0);
		if (ret != 0)
			break;
		size_t match_len = (size_t)(rm[0].rm_eo - rm[0].rm_so);
		off += (size_t)rm[0].rm_eo;
		++matches;
		if (match_len == 0) {
			if (off < buf_len)
				++off;
			prev_zero = 1;
		} else {
			prev_zero = 0;
		}
		if (matched_at_end)
			break;
	}
	return matches;
}

/* Simulate line counting with memchr (like jstr_countchr_len). */
static size_t
count_newlines(const char *buf, size_t buf_len)
{
	size_t count = 0;
	const char *p = buf;
	const char *end = buf + buf_len;
	while ((p = memchr(p, '\n', (size_t)(end - p))) != NULL) {
		++count;
		++p;
	}
	return count;
}

/* Simulate the old per-block line counting: count newlines in a sub-region. */
static size_t
count_newlines_region(const char *buf, size_t region_len)
{
	return count_newlines(buf, region_len);
}

int
main(void)
{
	printf("=== Benchmark: confirm scan (fixed-string + regex) ===\n\n");

	const size_t N_LINES = 50000;
	const size_t LINE_LEN = 80;
	const size_t BUF_SIZE = N_LINES * LINE_LEN;
	char *buf = bench_gen_text(N_LINES, LINE_LEN, 0);
	const char *find = "xxxx";
	const size_t find_len = strlen(find);

	printf("  Buffer: %zu lines × %zu bytes = %.1f MB\n\n", N_LINES, LINE_LEN, (double)BUF_SIZE / 1e6);

	/* --- Fixed-string scan --- */
	const size_t BUDGET = 200;
	BENCH_BEGIN("Fixed-string scan (memmem loop, budget=200)");
	BENCH_RUN(50, {
		volatile size_t m = scan_fixed(buf, BUF_SIZE, find, find_len, BUDGET);
		(void)m;
	})
	BENCH_END();

	/* --- Full fixed-string scan (no budget) --- */
	BENCH_BEGIN("Fixed-string scan (memmem loop, no budget)");
	BENCH_RUN(10, {
		volatile size_t m = scan_fixed(buf, BUF_SIZE, find, find_len, SIZE_MAX);
		(void)m;
	})
	BENCH_END();

	/* --- Regex scan --- */
	regex_t re;
	int ret = regcomp(&re, "xxxx", REG_EXTENDED);
	if (ret != 0) { fprintf(stderr, "regcomp failed\n"); return 1; }

	BENCH_BEGIN("Regex scan (regexec loop, budget=200)");
	BENCH_RUN(50, {
		volatile size_t m = scan_regex(buf, BUF_SIZE, &re, BUDGET);
		(void)m;
	})
	BENCH_END();

	BENCH_BEGIN("Regex scan (regexec loop, no budget)");
	BENCH_RUN(10, {
		volatile size_t m = scan_regex(buf, BUF_SIZE, &re, SIZE_MAX);
		(void)m;
	})
	BENCH_END();

	regfree(&re);

	/* --- Line counting --- */
	printf("\n  --- Line counting ---\n");
	BENCH_BEGIN("Count newlines (memchr, full buffer)");
	BENCH_RUN(50, {
		volatile size_t n = count_newlines(buf, BUF_SIZE);
		(void)n;
	})
	BENCH_END();

	/* Simulate counting newlines in 100 blocks (like confirm_scan_file) */
	const size_t N_BLOCKS = 100;
	const size_t BLOCK_SIZE = BUF_SIZE / N_BLOCKS;
	BENCH_BEGIN("Count newlines × 100 blocks (per-block memchr)");
	BENCH_RUN(50, {
		for (size_t b = 0; b < N_BLOCKS; ++b)
			count_newlines_region(buf + b * BLOCK_SIZE, BLOCK_SIZE);
	})
	BENCH_END();

	free(buf);
	return 0;
}
