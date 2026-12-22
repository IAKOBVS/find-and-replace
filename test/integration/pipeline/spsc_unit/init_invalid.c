/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_init_invalid_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	void *slots[8];
	spsc_chan_ty ch;
	CHECK(spsc_chan_init(&ch, slots, 0) == -1, "zero cap accepted");
	CHECK(spsc_chan_init(&ch, slots, 1) == -1, "cap 1 accepted");
	CHECK(spsc_chan_init(&ch, slots, 3) == -1, "non-power-of-two cap accepted");
	CHECK(spsc_chan_init(&ch, NULL, 8) == -1, "NULL slots accepted");
	CHECK(spsc_chan_init(&ch, slots, 2) == 0, "minimum cap rejected");
	return integration_failures != before;
}
