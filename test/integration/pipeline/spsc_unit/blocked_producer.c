/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_blocked_producer_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spsc_chan_ty *ch = spsc_chan_new(2);
	CHECK(ch != NULL, "new failed");
	if (ch == NULL)
		goto case_done;
	send_ctx_ty sc = { ch, 0, 0 };
	far_thread_ty thr;
	CHECK(FAR_THREAD_CREATE(&thr, send_until_closed, &sc) == FAR_THREAD_SUCCESS, "create producer failed");
	struct timespec ts = { 0, 5000000 };
	nanosleep(&ts, NULL);
	CHECK(!spsc_chan_is_closed(ch), "channel closed too early");
	spsc_chan_close(ch);
	CHECK(FAR_THREAD_JOIN(thr) == FAR_THREAD_SUCCESS, "join blocked producer failed");
	CHECK(sc.rc == -1, "blocked producer was not released by close");
	while (spsc_chan_recv(ch) != NULL) {}
	spsc_chan_free(ch);
case_done:
	return integration_failures != before;
}
