/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_blocked_consumer_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spsc_chan_ty *ch = spsc_chan_new(2);
	CHECK(ch != NULL, "new failed");
	if (ch == NULL)
		goto case_done;
	recv_ctx_ty rc = { ch, 0, 0 };
	far_thread_ty thr;
	CHECK(FAR_THREAD_CREATE(&thr, recv_until_closed, &rc) == FAR_THREAD_SUCCESS, "create consumer failed");
	struct timespec ts = { 0, 5000000 };
	nanosleep(&ts, NULL);
	spsc_chan_close(ch);
	CHECK(FAR_THREAD_JOIN(thr) == FAR_THREAD_SUCCESS, "join blocked consumer failed");
	CHECK(rc.rc == -1, "blocked consumer was not released by close");
	spsc_chan_free(ch);
case_done:
	return integration_failures != before;
}
