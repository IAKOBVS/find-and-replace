/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_init_static_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	void *slots[8];
	spsc_chan_ty ch;
	CHECK(spsc_chan_init(&ch, slots, 8) == 0, "static init failed");
	CHECK(spsc_chan_init(&ch, slots, 3) == -1, "non-power-of-two cap accepted");
	CHECK(spsc_chan_init(&ch, slots, 0) == -1, "zero cap accepted");
	CHECK(spsc_chan_init(&ch, NULL, 8) == -1, "NULL slots accepted");
	CHECK(spsc_chan_init(&ch, slots, 8) == 0, "re-init failed");
	CHECK(spsc_chan_is_closed(&ch) == 0, "re-init kept closed");
	for (size_t i = 0; i < N_BURST; ++i)
		CHECK(spsc_chan_send(&ch, (void *)(uintptr_t)(i + 1)) == 0, "static send failed");
	for (size_t i = 0; i < N_BURST; ++i) {
		void *v = spsc_chan_recv(&ch);
		CHECK(v == NULL || (uintptr_t)v == i + 1, "static order changed");
	}
	spsc_chan_close(&ch);
	CHECK(spsc_chan_recv(&ch) == NULL, "static close drain failed");
	CHECK(spsc_chan_send(&ch, (void *)1) == -1, "static send after close did not fail");
case_done:
	return integration_failures != before;
}
