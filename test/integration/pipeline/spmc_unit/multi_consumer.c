/* SPDX-License-Identifier: MIT */
#include "pipeline_spmc_case.h"

int
spmc_unit_multi_consumer_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spmc_slot_ty slots[CAP];
	spmc_chan_ty ch;
	CHECK(spmc_chan_init(&ch, slots, CAP) == 0, "init failed");
	atomic_int *seen = calloc(N_ITEMS, sizeof *seen);
	CHECK(seen != NULL, "calloc failed");
	if (seen == NULL)
		goto case_done;
	far_thread_ty threads[N_CONSUMERS];
	consume_ctx_ty ctx = { &ch, seen };
	for (size_t i = 0; i < N_CONSUMERS; ++i)
		CHECK(FAR_THREAD_CREATE(&threads[i], consume, &ctx) == FAR_THREAD_SUCCESS, "create consumer failed");
	for (size_t i = 0; i < N_ITEMS; ++i)
		CHECK(spmc_chan_send(&ch, (void *)(uintptr_t)(i + 1)) == 0, "send failed");
	for (size_t i = 0; i < N_CONSUMERS; ++i)
		CHECK(FAR_THREAD_JOIN(threads[i]) == FAR_THREAD_SUCCESS, "join failed");
	for (size_t i = 0; i < N_ITEMS; ++i) {
		if (atomic_load_explicit(&seen[i], memory_order_relaxed) != 1) {
			CHECK(0, "item missing or duplicated");
			break;
		}
	}
	free(seen);
case_done:
	return integration_failures != before;
}
