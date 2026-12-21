/* SPDX-License-Identifier: MIT */
#include "pipeline_spmc_case.h"

int
spmc_unit_is_closed_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spmc_slot_ty slots[CAP];
	spmc_chan_ty ch;
	CHECK(spmc_chan_init(&ch, slots, CAP) == 0, "init failed");
	CHECK(spmc_chan_is_closed(&ch) == 0, "new channel reported closed");
	spmc_chan_close(&ch);
	CHECK(spmc_chan_is_closed(&ch) == 1, "closed channel not reported closed");
	return integration_failures != before;
}
