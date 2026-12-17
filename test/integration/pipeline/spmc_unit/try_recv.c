/* SPDX-License-Identifier: MIT */
#include "pipeline_spmc_case.h"

int
spmc_unit_try_recv_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spmc_slot_ty slots[CAP];
	spmc_chan_ty ch;
	CHECK(spmc_chan_init(&ch, slots, CAP) == 0, "init failed");
	CHECK(spmc_chan_try_recv(&ch) == NULL, "try_recv empty not NULL");
	for (size_t i = 0; i < 3; ++i)
		CHECK(spmc_chan_send(&ch, (void *)(uintptr_t)(i + 1)) == 0, "send failed");
	for (size_t i = 0; i < 3; ++i)
		CHECK(spmc_chan_try_recv(&ch) == (void *)(uintptr_t)(i + 1), "try_recv order changed");
	CHECK(spmc_chan_try_recv(&ch) == NULL, "try_recv drained not NULL");
	spmc_chan_close(&ch);
	CHECK(spmc_chan_try_recv(&ch) == NULL, "try_recv after close not NULL");
case_done:
	return integration_failures != before;
}
