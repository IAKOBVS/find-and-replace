/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_close_drains_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spsc_chan_ty *ch = spsc_chan_new(8);
	CHECK(ch != NULL, "new failed");
	if (ch == NULL)
		goto case_done;
	for (size_t i = 0; i < N_BURST; ++i)
		CHECK(spsc_chan_send(ch, (void *)(uintptr_t)(i + 1)) == 0, "send before close failed");
	spsc_chan_close(ch);
	for (size_t i = 0; i < N_BURST; ++i) {
		void *v = spsc_chan_recv(ch);
		CHECK(v != NULL, "drain lost queued item");
		CHECK(v == NULL || (uintptr_t)v == i + 1, "drain order changed");
	}
	CHECK(spsc_chan_recv(ch) == NULL, "drained channel not NULL");
	CHECK(spsc_chan_send(ch, (void *)1) == -1, "send after close did not fail");
	spsc_chan_free(ch);
case_done:
	return integration_failures != before;
}
