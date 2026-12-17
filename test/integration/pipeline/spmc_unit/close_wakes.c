/* SPDX-License-Identifier: MIT */
#include "pipeline_spmc_case.h"

int
spmc_unit_close_wakes_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spmc_slot_ty slots[CAP];
	spmc_chan_ty ch;
	CHECK(spmc_chan_init(&ch, slots, CAP) == 0, "init failed");
	close_ctx_ty ctx = { &ch, (void *)(uintptr_t)1 };
	far_thread_ty thr;
	CHECK(FAR_THREAD_CREATE(&thr, recv_one, &ctx) == FAR_THREAD_SUCCESS, "create consumer failed");
	spmc_chan_close(&ch);
	CHECK(FAR_THREAD_JOIN(thr) == FAR_THREAD_SUCCESS, "join failed");
	CHECK(ctx.result == NULL, "recv after close not NULL");
	CHECK(spmc_chan_send(&ch, (void *)(uintptr_t)2) == -1, "send after close did not fail");
case_done:
	return integration_failures != before;
}
