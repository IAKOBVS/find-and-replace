/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_new_edge_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spsc_chan_free(NULL);
	CHECK(spsc_chan_new((size_t)-1) == NULL, "overflowing cap should fail");
#ifndef FAR_USE_PTHREAD
	CHECK(spsc_chan_new((size_t)1 << 62) == NULL, "overflowing slot bytes should fail");
#endif
	spsc_chan_ty *ch = spsc_chan_new(0);
	CHECK(ch != NULL, "zero cap should round up");
	if (ch == NULL)
		goto case_done;
	CHECK(spsc_chan_is_closed(ch) == 0, "fresh channel marked closed");
	spsc_chan_close(ch);
	CHECK(spsc_chan_is_closed(ch) == 1, "close not visible");
	spsc_chan_free(ch);
case_done:
	return integration_failures != before;
}
