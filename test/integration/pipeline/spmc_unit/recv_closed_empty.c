/* SPDX-License-Identifier: MIT */
#include "pipeline_spmc_case.h"

int
spmc_unit_recv_closed_empty_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spmc_slot_ty slots[CAP];
	spmc_chan_ty ch;
	CHECK(spmc_chan_init(&ch, slots, CAP) == 0, "init failed");
	spmc_chan_close(&ch);
	CHECK(spmc_chan_recv(&ch) == NULL, "recv closed empty not NULL");
	CHECK(spmc_chan_try_recv(&ch) == NULL, "try_recv closed empty not NULL");

	spmc_slot_ty queued_slots[CAP];
	spmc_chan_ty queued;
	CHECK(spmc_chan_init(&queued, queued_slots, CAP) == 0, "queued init failed");
	CHECK(spmc_chan_send(&queued, (void *)(uintptr_t)7) == 0, "send before close failed");
	spmc_chan_close(&queued);
	CHECK(spmc_chan_recv(&queued) == (void *)(uintptr_t)7, "closed channel lost queued item");
	CHECK(spmc_chan_recv(&queued) == NULL, "closed drained channel not NULL");
	return integration_failures != before;
}
