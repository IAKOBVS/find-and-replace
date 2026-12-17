/* SPDX-License-Identifier: MIT */
/* Benchmark: match_pushback realloc growth vs pre-allocation.
 *
 * Tests the cost of doubling realloc strategy (MATCHES_CAP_MIN=8)
 * vs pre-allocating to the known budget. Also tests the memset
 * cost of zeroing unused rm[] fields for fixed-string matches. */

#include "common.h"
#include <stddef.h>
#include <sys/types.h>

/* Replicate match_ty from common.h to avoid jstring dependency. */
#define NMATCH_MAX 10

typedef struct {
	size_t start;
	size_t end;
	size_t rm_off[NMATCH_MAX];
	size_t rm_len[NMATCH_MAX];
} match_bench_ty;

typedef struct {
	size_t cap;
	size_t size;
	match_bench_ty *data;
} matches_bench_ty;

#define MATCHES_CAP_MIN 8

static void
match_pushback_doubling(matches_bench_ty *m, size_t start, size_t end, int zero_rm)
{
	if (m->size >= m->cap) {
		m->cap = (m->cap == 0 ? MATCHES_CAP_MIN : m->cap * 2);
		m->data = (match_bench_ty *)realloc(m->data, m->cap * sizeof(match_bench_ty));
	}
	m->data[m->size].start = start;
	m->data[m->size].end = end;
	if (zero_rm)
		memset(m->data[m->size].rm_off, 0, sizeof(m->data[m->size].rm_off));
	++m->size;
}

static void
match_pushback_prealloc(matches_bench_ty *m, size_t start, size_t end, int zero_rm)
{
	m->data[m->size].start = start;
	m->data[m->size].end = end;
	if (zero_rm)
		memset(m->data[m->size].rm_off, 0, sizeof(m->data[m->size].rm_off));
	++m->size;
}

int
main(void)
{
	printf("=== Benchmark: match_pushback realloc vs pre-alloc ===\n\n");

	const int N = 4096;

	/* --- Doubling realloc from 0 --- */
	BENCH_BEGIN("Doubling realloc (cap_min=8, N=4096)");
	BENCH_RUN(200, {
		matches_bench_ty m = { 0 };
		for (int i = 0; i < N; ++i)
			match_pushback_doubling(&m, (size_t)i, (size_t)(i + 5), 1);
		free(m.data);
	})
	BENCH_END();

	/* --- Pre-alloc to N, then push --- */
	BENCH_BEGIN("Pre-alloc to N, then push (N=4096)");
	BENCH_RUN(200, {
		matches_bench_ty m = { 0 };
		m.cap = (size_t)N;
		m.data = (match_bench_ty *)malloc(m.cap * sizeof(match_bench_ty));
		for (int i = 0; i < N; ++i)
			match_pushback_prealloc(&m, (size_t)i, (size_t)(i + 5), 1);
		free(m.data);
	})
	BENCH_END();

	/* --- Doubling realloc without memset (fixed-string path) --- */
	BENCH_BEGIN("Doubling realloc, no memset (fixed-string)");
	BENCH_RUN(200, {
		matches_bench_ty m = { 0 };
		for (int i = 0; i < N; ++i)
			match_pushback_doubling(&m, (size_t)i, (size_t)(i + 5), 0);
		free(m.data);
	})
	BENCH_END();

	/* --- Pre-alloc without memset --- */
	BENCH_BEGIN("Pre-alloc, no memset (fixed-string)");
	BENCH_RUN(200, {
		matches_bench_ty m = { 0 };
		m.cap = (size_t)N;
		m.data = (match_bench_ty *)malloc(m.cap * sizeof(match_bench_ty));
		for (int i = 0; i < N; ++i)
			match_pushback_prealloc(&m, (size_t)i, (size_t)(i + 5), 0);
		free(m.data);
	})
	BENCH_END();

	/* --- Small N (8 matches, typical TUI budget) --- */
	const int SMALL = 52; /* typical match_budget for 24-row terminal */
	printf("\n  --- Small N=%d (typical TUI budget) ---\n", SMALL);

	BENCH_BEGIN("Doubling realloc (N=52)");
	BENCH_RUN(5000, {
		matches_bench_ty m = { 0 };
		for (int i = 0; i < SMALL; ++i)
			match_pushback_doubling(&m, (size_t)i, (size_t)(i + 5), 1);
		free(m.data);
	})
	BENCH_END();

	BENCH_BEGIN("Pre-alloc (N=52)");
	BENCH_RUN(5000, {
		matches_bench_ty m = { 0 };
		m.cap = (size_t)SMALL;
		m.data = (match_bench_ty *)malloc(m.cap * sizeof(match_bench_ty));
		for (int i = 0; i < SMALL; ++i)
			match_pushback_prealloc(&m, (size_t)i, (size_t)(i + 5), 1);
		free(m.data);
	})
	BENCH_END();

	return 0;
}
