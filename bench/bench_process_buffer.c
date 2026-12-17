/* SPDX-License-Identifier: MIT */
/* Benchmark: process_buffer — fixed-string and regex replacement.
 *
 * Measures the core replacement engine throughput: how fast the tool
 * can replace all occurrences of a pattern in a buffer. Tests both
 * fixed-string (Two-Way) and regex (POSIX) paths with global and
 * single-replacement modes. */

#include "common.h"
#include <string.h>
#include <regex.h>

/* Simulate fixed-string global replace: find all occurrences, copy
 * buffer with replacements inline. This mirrors jstr_rplcn_len_exec_j. */
static size_t
replace_fixed_global(char *buf, size_t buf_len,
                     const char *find, size_t find_len,
                     const char *rplc, size_t rplc_len,
                     char *out)
{
	size_t out_len = 0;
	size_t replacements = 0;
	size_t off = 0;
	while (off < buf_len) {
		const char *hit = (const char *)memmem(buf + off, buf_len - off, find, find_len);
		if (hit == NULL) {
			memcpy(out + out_len, buf + off, buf_len - off);
			out_len += buf_len - off;
			break;
		}
		size_t prefix = (size_t)(hit - buf - off);
		memcpy(out + out_len, buf + off, prefix);
		out_len += prefix;
		memcpy(out + out_len, rplc, rplc_len);
		out_len += rplc_len;
		off += prefix + find_len;
		++replacements;
	}
	return replacements;
}

/* Simulate regex global replace: regexec per match, copy with replacement. */
static size_t
replace_regex_global(char *buf, size_t buf_len,
                     const regex_t *re,
                     const char *rplc, size_t rplc_len,
                     char *out)
{
	size_t out_len = 0;
	size_t replacements = 0;
	size_t off = 0;
	int prev_zero = 1;
	while (off <= buf_len) {
		int matched_at_end = (off == buf_len);
		if (matched_at_end) {
			if (!prev_zero)
				break;
		}
		regmatch_t rm[10];
		int ret = regexec(re, buf + off, 10, rm, 0);
		if (ret != 0) {
			memcpy(out + out_len, buf + off, buf_len - off);
			out_len += buf_len - off;
			break;
		}
		size_t match_len = (size_t)(rm[0].rm_eo - rm[0].rm_so);
		/* Copy prefix before match */
		size_t prefix = (size_t)rm[0].rm_so;
		memcpy(out + out_len, buf + off, prefix);
		out_len += prefix;
		/* Copy replacement */
		memcpy(out + out_len, rplc, rplc_len);
		out_len += rplc_len;
		off += prefix + match_len;
		++replacements;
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
	return replacements;
}

int
main(void)
{
	printf("=== Benchmark: process_buffer replacement ===\n\n");

	const size_t N_LINES = 50000;
	const size_t LINE_LEN = 80;
	const size_t BUF_SIZE = N_LINES * LINE_LEN;
	char *buf = bench_gen_text(N_LINES, LINE_LEN, 0);
	char *out = (char *)malloc(BUF_SIZE * 2);
	const char *find = "xxxx";
	const char *rplc = "YYYY";
	const size_t find_len = 4;
	const size_t rplc_len = 4;

	printf("  Buffer: %zu lines × %zu bytes = %.1f MB\n", N_LINES, LINE_LEN, (double)BUF_SIZE / 1e6);
	printf("  Pattern: \"%s\" → \"%s\" (same length)\n\n", find, rplc);

	/* --- Fixed-string global replace --- */
	BENCH_BEGIN("Fixed-string global replace (50K lines)");
	BENCH_RUN(20, {
		/* Work on a copy since replace is destructive */
		memcpy(out, buf, BUF_SIZE);
		volatile size_t r = replace_fixed_global(out, BUF_SIZE, find, find_len, rplc, rplc_len, out);
		(void)r;
	})
	BENCH_END();

	/* --- Regex global replace --- */
	regex_t re;
	int ret = regcomp(&re, "xxxx", REG_EXTENDED);
	if (ret != 0) { fprintf(stderr, "regcomp failed\n"); return 1; }

	BENCH_BEGIN("Regex global replace (50K lines)");
	BENCH_RUN(20, {
		memcpy(out, buf, BUF_SIZE);
		volatile size_t r = replace_regex_global(out, BUF_SIZE, &re, rplc, rplc_len, out);
		(void)r;
	})
	BENCH_END();

	regfree(&re);

	/* --- Single replacement (-G) --- */
	printf("\n  --- Single replacement (-G mode) ---\n");
	BENCH_BEGIN("Fixed-string single replace (50K lines)");
	BENCH_RUN(50, {
		memcpy(out, buf, BUF_SIZE);
		/* Just find first occurrence */
		const char *hit = (const char *)memmem(buf, BUF_SIZE, find, find_len);
		(void)hit;
	})
	BENCH_END();

	/* --- Small buffer replacement --- */
	printf("\n  --- Small buffer (1KB, 12 lines) ---\n");
	const size_t SMALL = 12 * 80;
	BENCH_BEGIN("Fixed-string replace (1KB)");
	BENCH_RUN(5000, {
		memcpy(out, buf, SMALL);
		volatile size_t r = replace_fixed_global(out, SMALL, find, find_len, rplc, rplc_len, out);
		(void)r;
	})
	BENCH_END();

	BENCH_BEGIN("Regex replace (1KB)");
	BENCH_RUN(5000, {
		memcpy(out, buf, SMALL);
		ret = regcomp(&re, "xxxx", REG_EXTENDED);
		volatile size_t r = replace_regex_global(out, SMALL, &re, rplc, rplc_len, out);
		(void)r;
		regfree(&re);
	})
	BENCH_END();

	free(buf);
	free(out);
	return 0;
}
