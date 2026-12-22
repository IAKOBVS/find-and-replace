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

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

static far_grep_msg_ty unit_blocked_msg;
static atomic_int unit_sender_done;
static atomic_int unit_stop_done;

static void *
unit_blocking_sender(void *arg)
{
	(void)arg;
	(void)pipeline_grep_msg_send(0, &unit_blocked_msg);
	atomic_store(&unit_sender_done, 1);
	return NULL;
}

static void *
unit_stop_caller(void *arg)
{
	(void)arg;
	stop_grep(1);
	atomic_store(&unit_stop_done, 1);
	return NULL;
}

static void
unit_drain_grep_msg(void)
{
	far_grep_msg_ty *msg;
	while ((msg = pipeline_grep_msg_try_recv(0)) != NULL) {
		if (msg != &unit_blocked_msg)
			free(msg);
	}
}

int
main(void)
{
	memset(&P, 0, sizeof P);
	P.workers = static_workers;
	P.worker_count = 1;
	P.grep_threads = static_grep_threads;
	unit_pipe_worker_init(0);

	/* Regression: after C exits, D can be blocked publishing to a full
	 * grep_msg queue; stop_grep must not join it forever. */
	for (size_t i = 0; i < PIPELINE_GREP_MSG_DEPTH; ++i)
		CHECK(pipeline_grep_msg_send(0, calloc(1, sizeof(far_grep_msg_ty))) == 0);
	atomic_init(&unit_sender_done, 0);
	atomic_init(&unit_stop_done, 0);
	pthread_t sender;
	pthread_t stopper;
	CHECK(pthread_create(&sender, NULL, unit_blocking_sender, NULL) == 0);
	P.grep_threads[0] = sender;
	CHECK(pthread_create(&stopper, NULL, unit_stop_caller, NULL) == 0);
	for (int i = 0; i < 300 && !atomic_load(&unit_stop_done); ++i) {
		struct timespec ts = { 0, 10000000 };
		nanosleep(&ts, NULL);
	}
	const int stop_hung = !atomic_load(&unit_stop_done);
	CHECK(!stop_hung);
	if (stop_hung)
		unit_drain_grep_msg();
	pthread_join(stopper, NULL);
	/* stop_grep already joined sender (the D thread), so joining it again
	 * here would be a double pthread_join. */
	unit_drain_grep_msg();
	CHECK(atomic_load(&unit_sender_done) != 0);
	grep_cfg_ty *cfg = pipeline_grep_cfg_try_recv(0);
	CHECK(cfg != NULL);
	free(cfg);
	SPEC_SYMBOL(stop_grep);
	UNIT_DONE();
}
