/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2023-2026 James Tirta Halim <tirtajames45 at gmail dot com> */

#include "../include/spsc.h"

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define POLL_ITERS 2000000
#define POLL_MAX_WORKERS 64

static spsc_chan_ty chans[POLL_MAX_WORKERS];
static void *slots[POLL_MAX_WORKERS][2];
static alignas(64) atomic_bool flags[POLL_MAX_WORKERS];
static alignas(64) atomic_uint_fast64_t bitmap;

static volatile size_t sink;

static uint64_t
now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t
bench_poll(size_t workers)
{
	const uint64_t t0 = now_ns();
	for (size_t i = 0; i < POLL_ITERS; ++i)
		for (size_t w = 0; w < workers; ++w)
			if (spsc_chan_try_recv(&chans[w]) != NULL)
				++sink;
	return now_ns() - t0;
}

static uint64_t
bench_flags(size_t workers)
{
	const uint64_t t0 = now_ns();
	for (size_t i = 0; i < POLL_ITERS; ++i)
		for (size_t w = 0; w < workers; ++w)
			if (atomic_load_explicit(&flags[w], memory_order_relaxed))
				++sink;
	return now_ns() - t0;
}

static uint64_t
bench_bitmap(void)
{
	const uint64_t t0 = now_ns();
	for (size_t i = 0; i < POLL_ITERS; ++i)
		if (atomic_load_explicit(&bitmap, memory_order_relaxed) != 0)
			++sink;
	return now_ns() - t0;
}

static uint64_t
bench_producer_flag(size_t workers)
{
	const uint64_t t0 = now_ns();
	for (size_t i = 0; i < POLL_ITERS; ++i)
		atomic_store_explicit(&flags[i % workers], true, memory_order_release);
	return now_ns() - t0;
}

static uint64_t
bench_producer_bitmap(size_t workers)
{
	const uint64_t t0 = now_ns();
	for (size_t i = 0; i < POLL_ITERS; ++i)
		atomic_fetch_or_explicit(&bitmap, (uint_fast64_t)1U << (i % workers), memory_order_release);
	return now_ns() - t0;
}

int
main(void)
{
	const size_t counts[] = {1, 4, 6, 8, 12, 16, 32, 64};
	printf("=== Benchmark: ready-flag poll primitives ===\n");
	printf("  Iterations per case: %d\n\n", POLL_ITERS);
	for (size_t i = 0; i < POLL_MAX_WORKERS; ++i) {
		if (spsc_chan_init(&chans[i], slots[i], 2) != 0)
			return 1;
		atomic_init(&flags[i], false);
	}
	atomic_init(&bitmap, 0);

	for (size_t k = 0; k < sizeof counts / sizeof counts[0]; ++k) {
		const size_t w = counts[k];
		const uint64_t poll = bench_poll(w);
		const uint64_t flags = bench_flags(w);
		const uint64_t pflag = bench_producer_flag(w);
		const uint64_t pbits = bench_producer_bitmap(w);
		printf("  workers=%2zu poll=%6.2f ns/iter (%5.2f ns/worker) flags=%6.2f ns/iter producer_flag=%5.2f ns producer_bitmap=%5.2f ns",
		       w, (double)poll / POLL_ITERS, (double)poll / POLL_ITERS / w,
		       (double)flags / POLL_ITERS, (double)pflag / POLL_ITERS,
		       (double)pbits / POLL_ITERS);
		if (w <= 64)
			printf(" bitmap_load=%5.2f ns", (double)bench_bitmap() / POLL_ITERS);
		printf("\n");
	}
	return 0;
}
