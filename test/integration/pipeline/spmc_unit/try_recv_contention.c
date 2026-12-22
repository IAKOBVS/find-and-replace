/* SPDX-License-Identifier: MIT */
#include "pipeline_spmc_case.h"

typedef struct {
	spmc_chan_ty *ch;
	atomic_int *seen;
	atomic_int *remaining;
	int rc;
} try_recv_ctx_ty;

static far_thread_ret_ty
try_recv_until_done(void *arg)
{
	try_recv_ctx_ty *ctx = (try_recv_ctx_ty *)(void *)arg;
	ctx->rc = 0;
	for (size_t spins = 0; atomic_load_explicit(ctx->remaining, memory_order_acquire) > 0; ++spins) {
		if (spins >= 100000000) {
			ctx->rc = -1;
			break;
		}
		void *v = spmc_chan_try_recv(ctx->ch);
		if (v == NULL) {
			sched_yield();
			continue;
		}
		const size_t idx = (size_t)(uintptr_t)v - 1;
		if (idx >= CAP) {
			ctx->rc = -2;
			break;
		}
		atomic_fetch_add_explicit(&ctx->seen[idx], 1, memory_order_relaxed);
		atomic_fetch_sub_explicit(ctx->remaining, 1, memory_order_acq_rel);
	}
	return FAR_THREAD_RETURN;
}

int
spmc_unit_try_recv_contention_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spmc_slot_ty slots[CAP];
	spmc_chan_ty ch;
	CHECK(spmc_chan_init(&ch, slots, CAP) == 0, "init failed");
	for (size_t i = 0; i < CAP; ++i)
		CHECK(spmc_chan_send(&ch, (void *)(uintptr_t)(i + 1)) == 0, "send failed");
	atomic_int seen[CAP];
	atomic_int remaining;
	for (size_t i = 0; i < CAP; ++i)
		atomic_init(&seen[i], 0);
	atomic_init(&remaining, CAP);
	try_recv_ctx_ty ctx[2];
	for (size_t i = 0; i < 2; ++i) {
		ctx[i].ch = &ch;
		ctx[i].seen = seen;
		ctx[i].remaining = &remaining;
		ctx[i].rc = 0;
	}
	far_thread_ty threads[2];
	for (size_t i = 0; i < 2; ++i)
		CHECK(FAR_THREAD_CREATE(&threads[i], try_recv_until_done, &ctx[i]) == FAR_THREAD_SUCCESS,
		      "create consumer failed");
	for (size_t i = 0; i < 2; ++i)
		CHECK(FAR_THREAD_JOIN(threads[i]) == FAR_THREAD_SUCCESS, "join consumer failed");
	for (size_t i = 0; i < 2; ++i)
		CHECK(ctx[i].rc == 0, "consumer reported an error");
	CHECK(atomic_load_explicit(&remaining, memory_order_acquire) == 0, "items left unconsumed");
	for (size_t i = 0; i < CAP; ++i) {
		if (atomic_load_explicit(&seen[i], memory_order_relaxed) != 1) {
			CHECK(0, "item missing or duplicated");
			break;
		}
	}
	return integration_failures != before;
}
