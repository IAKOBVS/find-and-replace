/* SPDX-License-Identifier: MIT */
/* Benchmark: O(files × matches) unique-file counter vs bitset approach.
 *
 * This is the P0 bottleneck from the optimization analysis. The current
 * code counts unique files by scanning all grep_lines for each file,
 * giving O(files × matches) per TUI redraw. A bitset reduces this to
 * O(matches + files). */

#include "common.h"
#include <stdint.h>

#define N_FILES   4000
#define N_MATCHES 50000

/* Simulated grep_line_ty with just a file index (like fname pointer identity). */
typedef struct {
	unsigned int file_idx;
} grep_line_sim;

/* Simulated file_ty with just a file index. */
typedef struct {
	unsigned int file_idx;
} file_sim;

/* Current approach: O(files × matches) nested loop. */
static size_t
count_unique_naive(const file_sim *files, size_t n_files,
                   const grep_line_sim *lines, size_t n_lines)
{
	size_t files_matched = 0;
	for (size_t k = 0; k < n_files; ++k) {
		int found = 0;
		for (size_t j = 0; j < n_lines; ++j) {
			if (lines[j].file_idx == files[k].file_idx) {
				found = 1;
				break;
			}
		}
		if (found)
			files_matched++;
	}
	return files_matched;
}

/* Optimized approach: mark bitset during collection, count marks. */
static size_t
count_unique_bitset(size_t n_files,
                   const grep_line_sim *lines, size_t n_lines,
                   uint8_t *marked)
{
	memset(marked, 0, n_files);
	for (size_t j = 0; j < n_lines; ++j)
		marked[lines[j].file_idx] = 1;
	size_t files_matched = 0;
	for (size_t k = 0; k < n_files; ++k)
		files_matched += marked[k];
	return files_matched;
}

int
main(void)
{
	printf("=== Benchmark: grep unique-file counter ===\n");
	printf("  Files: %d, Matches: %d\n\n", N_FILES, N_MATCHES);

	/* Build simulated data. Distribute matches across files with a
	 * skewed distribution (Pareto-like: a few files have many matches). */
	file_sim *files = (file_sim *)calloc(N_FILES, sizeof(file_sim));
	grep_line_sim *lines = (grep_line_sim *)calloc(N_MATCHES, sizeof(grep_line_sim));
	uint8_t *marked = (uint8_t *)calloc(N_FILES, 1);
	if (!files || !lines || !marked) { perror("calloc"); return 1; }

	for (size_t i = 0; i < N_FILES; ++i)
		files[i].file_idx = (unsigned int)i;

	/* 80% of matches go to 20% of files. */
	for (size_t i = 0; i < N_MATCHES; ++i) {
		if (i < N_MATCHES * 8 / 10)
			lines[i].file_idx = (unsigned int)(i % (N_FILES / 5));
		else
			lines[i].file_idx = (unsigned int)(N_FILES / 5 + i % (N_FILES * 4 / 5));
	}

	/* --- Naive O(files × matches) --- */
	BENCH_BEGIN("Naive O(files × matches) [current]");
	BENCH_RUN(50, {
		volatile size_t r = count_unique_naive(files, N_FILES, lines, N_MATCHES);
		(void)r;
	})
	BENCH_END();

	/* --- Bitset O(matches + files) --- */
	BENCH_BEGIN("Bitset O(matches + files) [optimized]");
	BENCH_RUN(50, {
		volatile size_t r = count_unique_bitset(N_FILES, lines, N_MATCHES, marked);
		(void)r;
	})
	BENCH_END();

	/* --- Scaling test: 1K files, 10K matches --- */
	printf("\n  --- Scaling: 1K files, 10K matches ---\n");
	const size_t n_files2 = 1000, n_matches2 = 10000;
	file_sim *files2 = (file_sim *)calloc(n_files2, sizeof(file_sim));
	grep_line_sim *lines2 = (grep_line_sim *)calloc(n_matches2, sizeof(grep_line_sim));
	if (!files2 || !lines2) { perror("calloc"); return 1; }
	for (size_t i = 0; i < n_files2; ++i)
		files2[i].file_idx = (unsigned int)i;
	for (size_t i = 0; i < n_matches2; ++i)
		lines2[i].file_idx = (unsigned int)(i % n_files2);

	BENCH_BEGIN("Naive 1K×10K");
	BENCH_RUN(200, {
		volatile size_t r = count_unique_naive(files2, n_files2, lines2, n_matches2);
		(void)r;
	})
	BENCH_END();

	BENCH_BEGIN("Bitset 1K×10K");
	BENCH_RUN(200, {
		volatile size_t r = count_unique_bitset(n_files2, lines2, n_matches2, marked);
		(void)r;
	})
	BENCH_END();

	free(files);
	free(lines);
	free(marked);
	free(files2);
	free(lines2);
	return 0;
}
