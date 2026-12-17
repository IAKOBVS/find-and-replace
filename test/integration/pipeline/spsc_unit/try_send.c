/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_try_send_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spsc_chan_ty *ch = spsc_chan_new(4);
	CHECK(ch != NULL, "new failed");
	if (ch == NULL)
		goto case_done;
	CHECK(spsc_chan_try_send(ch, (void *)(uintptr_t)1) == 0, "try_send 1 failed");
	CHECK(spsc_chan_try_send(ch, (void *)(uintptr_t)2) == 0, "try_send 2 failed");
	CHECK(spsc_chan_try_send(ch, (void *)(uintptr_t)3) == 0, "try_send 3 failed");
	CHECK(spsc_chan_try_send(ch, (void *)(uintptr_t)4) == 0, "try_send 4 failed");
	CHECK(spsc_chan_try_send(ch, (void *)(uintptr_t)5) == -1, "try_send full did not fail");
	CHECK(spsc_chan_recv(ch) == (void *)(uintptr_t)1, "try_send order changed");
	CHECK(spsc_chan_try_send(ch, (void *)(uintptr_t)5) == 0, "try_send after space failed");
	spsc_chan_close(ch);
	CHECK(spsc_chan_try_send(ch, (void *)(uintptr_t)6) == -1, "try_send after close did not fail");
	spsc_chan_free(ch);
case_done:
	return integration_failures != before;
}
