/* SPDX-License-Identifier: MIT */
#include "pipeline_spmc_case.h"

int
spmc_unit_invalid_cap_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spmc_slot_ty slots[CAP];
	spmc_chan_ty ch;
	CHECK(spmc_chan_init(&ch, slots, 3) == -1, "non-power-of-two cap accepted");
	CHECK(spmc_chan_init(&ch, slots, 0) == -1, "zero cap accepted");
	CHECK(spmc_chan_init(&ch, NULL, CAP) == -1, "NULL slots accepted");
	CHECK(spmc_chan_init(&ch, slots, CAP) == 0, "valid init failed");
case_done:
	return integration_failures != before;
}
