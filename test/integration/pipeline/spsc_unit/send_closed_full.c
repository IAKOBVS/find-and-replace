/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_send_closed_full_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spsc_chan_ty *ch = spsc_chan_new(2);
	CHECK(ch != NULL, "new failed");
	if (ch == NULL)
		goto case_done;
	CHECK(spsc_chan_send(ch, (void *)(uintptr_t)1) == 0, "send 1 failed");
	CHECK(spsc_chan_send(ch, (void *)(uintptr_t)2) == 0, "send 2 failed");
	CHECK(spsc_chan_try_send(ch, (void *)(uintptr_t)3) == -1, "try_send full did not fail");
	spsc_chan_close(ch);
	CHECK(spsc_chan_send(ch, (void *)(uintptr_t)4) == -1, "send closed while full did not fail");
	CHECK(spsc_chan_recv(ch) == (void *)(uintptr_t)1, "drain order changed at 1");
	CHECK(spsc_chan_recv(ch) == (void *)(uintptr_t)2, "drain order changed at 2");
	CHECK(spsc_chan_recv(ch) == NULL, "drained channel not NULL");
	spsc_chan_free(ch);
case_done:
	return integration_failures != before;
}
