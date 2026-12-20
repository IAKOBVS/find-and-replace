#include "unit_harness.h"
#include "../../../../src/pipeline.c"

static void
unit_pipe_worker_init(size_t worker)
{
	b_worker_ty *w = &P.workers[worker];
	(void)spsc_chan_init(&w->done, w->done_slots, PIPELINE_DONE_DEPTH);
	(void)spsc_chan_init(&w->grep_work, w->grep_work_slots, PIPELINE_GREP_WORK_DEPTH);
	(void)spsc_chan_init(&w->res_return, w->res_return_slots, PIPELINE_RESULT_RETURN_DEPTH);
	(void)atomic_init(&w->eos_epoch, 0);
	(void)spsc_chan_init(&w->grep_cfg, w->grep_cfg_slots, PIPELINE_UI_DEPTH);
	(void)spsc_chan_init(&w->grep_msg, w->grep_msg_slots, PIPELINE_GREP_MSG_DEPTH);
	(void)spsc_chan_init(&w->grep_msg_return, w->grep_msg_return_slots, PIPELINE_GREP_MSG_RETURN_DEPTH);
	(void)spsc_chan_init(&w->grep_retire, w->grep_retire_slots, PIPELINE_GREP_RETIRE_DEPTH);
	(void)spsc_chan_init(&w->retire_node_return, w->retire_node_return_slots, PIPELINE_RETIRE_NODE_RETURN_DEPTH);
}

int
main(void)
{
	void *ack_slots[PIPELINE_UI_DEPTH];
	void *cmd_slots[PIPELINE_UI_DEPTH];
	far_result_ty res;
	far_grep_msg_ty msg;
	grep_cfg_ty cfg;
	grep_lines_ty lines;
	memset(&res, 0, sizeof res);
	memset(&msg, 0, sizeof msg);
	memset(&cfg, 0, sizeof cfg);
	memset(&lines, 0, sizeof lines);

	memset(&P, 0, sizeof P);
	P.workers = static_workers;
	P.worker_count = 1;
	unit_pipe_worker_init(0);

	/* Worker index out of range: every accessor reports empty/failure. */
	CHECK(pipeline_worker_eos_mark(1, 1) == 0);
	CHECK(pipeline_retire_node_return_try_send(1, &res) == -1);
	CHECK(pipeline_retire_node_return_try_recv(1) == NULL);
	CHECK(pipeline_grep_msg_return_try_send(1, &msg) == -1);
	CHECK(pipeline_grep_msg_return_try_recv(1) == NULL);
	CHECK(pipeline_result_return_try_send(1, &res) == -1);
	CHECK(pipeline_result_return_try_recv(1) == NULL);
	CHECK(pipeline_done_send(1, &res) == -1);
	CHECK(pipeline_done_try_recv(1) == NULL);
	CHECK(pipeline_grep_work_send(1, &res) == -1);
	CHECK(pipeline_grep_work_try_recv(1) == NULL);
	CHECK(pipeline_grep_msg_send(1, &msg) == -1);
	CHECK(pipeline_grep_msg_recv(1) == NULL);
	CHECK(pipeline_grep_msg_try_recv(1) == NULL);
	CHECK(pipeline_grep_cfg_send(1, &cfg) == -1);
	CHECK(pipeline_grep_cfg_recv(1) == NULL);
	CHECK(pipeline_grep_cfg_try_recv(1) == NULL);
	CHECK(pipeline_grep_retire_try_send(1, &lines) == -1);
	CHECK(pipeline_grep_retire_try_recv(1) == NULL);

	/* NULL payloads are rejected by the pointer-carrying senders. */
	CHECK(pipeline_retire_node_return_try_send(0, NULL) == -1);
	CHECK(pipeline_grep_msg_return_try_send(0, NULL) == -1);
	CHECK(pipeline_result_return_try_send(0, NULL) == -1);

	/* set_workers is a no-op while the pipeline is not stopped. */
	atomic_store_explicit(&pipe_life, PIPE_RUNNING, memory_order_release);
	P.requested_workers = 7;
	pipeline_set_workers(3);
	CHECK(P.requested_workers == 7);
	atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);

	/* worker_count falls back to default_workers(). */
	P.worker_count = 0;
	P.requested_workers = 0;
	unsetenv("FAR_THREADS");
	CHECK(pipeline_worker_count() >= 1);
	P.worker_count = 1;

	/* Blocking receives on closed channels report end-of-stream. */
	CHECK(spsc_chan_init(&P.ui_ack, ack_slots, PIPELINE_UI_DEPTH) == 0);
	CHECK(spsc_chan_init(&P.ui_cmd, cmd_slots, PIPELINE_UI_DEPTH) == 0);
	spsc_chan_close(&P.ui_ack);
	CHECK(pipeline_ui_ack_recv() == -1);
	spsc_chan_close(&P.ui_cmd);
	CHECK(pipeline_ui_finish() == -1);

	/* free_state drains objects left in the per-worker return queues. */
	far_grep_msg_ty *m = calloc(1, sizeof *m);
	far_result_ty *r = calloc(1, sizeof *r);
	void *n = calloc(1, 1);
	CHECK(m != NULL && r != NULL && n != NULL);
	CHECK(pipeline_grep_msg_return_try_send(0, m) == 0);
	CHECK(pipeline_result_return_try_send(0, r) == 0);
	CHECK(pipeline_retire_node_return_try_send(0, n) == 0);
	free_state();
	CHECK(P.workers == NULL);
	CHECK(P.worker_count == 0);
	SPEC_SYMBOL(pipeline_worker_eos_mark);
	UNIT_DONE();
}
