/* SPDX-License-Identifier: MIT */
#include "pipeline_spsc_case.h"

int
spsc_unit_fifo_case(int argc, char **argv)
{
	(void)argc;
	(void)argv;
	int before = integration_failures;
	spsc_chan_ty *ch = spsc_chan_new(8);
	CHECK(ch != NULL, "new failed");
	if (ch == NULL)
		goto case_done;
	send_ctx_ty sc = { ch, N_ITEMS, 0 };
	recv_ctx_ty rc = { ch, N_ITEMS, 0 };
	far_thread_ty thr;
	CHECK(FAR_THREAD_CREATE(&thr, send_many, &sc) == FAR_THREAD_SUCCESS, "create producer failed");
	CHECK(recv_many(&rc) == 0, "consumer crashed");
	CHECK(FAR_THREAD_JOIN(thr) == FAR_THREAD_SUCCESS, "join producer failed");
	CHECK(sc.rc == 0, "producer reported closed");
	CHECK(rc.rc == 0, "consumer saw wrong order or closed");
	spsc_chan_close(ch);
	CHECK(spsc_chan_recv(ch) == NULL, "recv after close not NULL");
	spsc_chan_free(ch);
case_done:
	return integration_failures != before;
}
