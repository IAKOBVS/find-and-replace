/* SPDX-License-Identifier: MIT */
/* Benchmarks for find-and-replace hot paths. */

#ifndef BENCH_COMMON_H
#define BENCH_COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>

static double
bench_now(void)
{
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (double)tv.tv_sec + (double)tv.tv_usec * 1e-6;
}

/* Generate a buffer of `lines` lines, each `line_len` bytes (incl. '\n').
 * Caller must free(). If `unique_files` > 0, interleaves filenames via
 * "FILE<N>:<content>\n" prefix to simulate grep output across files. */
static char *
bench_gen_text(size_t lines, size_t line_len, size_t unique_files)
{
	const size_t total = lines * line_len;
	char *buf = (char *)malloc(total + 1);
	if (!buf) { perror("malloc"); exit(1); }
	char *p = buf;
	for (size_t i = 0; i < lines; ++i) {
		if (unique_files > 0) {
			size_t fnum = i % unique_files;
			int n = snprintf(p, line_len, "file%zu.txt:", fnum);
			size_t remaining = line_len - (size_t)n;
			if (remaining > 0) {
				memset(p + n, 'x', remaining - 1);
				p[n + remaining - 1] = '\n';
			}
		} else {
			memset(p, 'a', line_len - 1);
			p[line_len - 1] = '\n';
		}
		p += line_len;
	}
	*buf = '\0'; /* not used as string */
	return buf;
}

#define BENCH_BEGIN(name)                                             \
	do {                                                          \
		double _t0, _t1;                                       \
		printf("  %-50s ", name);

#define BENCH_RUN(iterations, code)                                    \
		_t0 = bench_now();                                    \
		for (int _i = 0; _i < (iterations); ++_i) {          \
			code;                                       \
		}                                                      \
		_t1 = bench_now();                                    \
		printf("%8.3f ms  (%d iters, %.3f ms/iter)\n",        \
		       (_t1 - _t0) * 1000, (iterations),              \
		       (_t1 - _t0) * 1000.0 / (iterations));

#define BENCH_END()                                                   \
	} while (0)

#endif /* BENCH_COMMON_H */
