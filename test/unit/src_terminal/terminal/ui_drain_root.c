#include "unit_harness.h"
#include "../../../../src/terminal.c"

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

static void
unit_jset(jstr_ty *j, const char *s)
{
	jstr_empty_j(j);
	(void)jstr_append_len_j(j, s, strlen(s));
}

static void
unit_jfree(jstr_ty *j)
{
	jstr_free_j(j);
}

static root_ctx_ty unit_root;
static args_ty unit_args;
static jstr_twoway_ty unit_twoway;

static void
unit_root_init(void)
{
	memset(&unit_root, 0, sizeof unit_root);
	memset(&unit_args, 0, sizeof unit_args);
	unit_root.a = &unit_args;
	unit_root.t = &unit_twoway;
	atomic_init(&unit_root.cancel, false);
	atomic_init(&unit_root.total, 0);
	atomic_init(&unit_root.jobs_done, 0);
	atomic_init(&unit_root.workers_done, 0);
	atomic_init(&unit_root.eos_taken, false);
	atomic_init(&unit_root.eos_sent, false);
	atomic_init(&unit_root.phase, ROOT_STARTING);
	atomic_init(&unit_root.ftw_ret, 0);
	atomic_init(&unit_root.prod_errs, 0);
}

static void
unit_twoway_init(const char *find)
{
	memset(&unit_twoway, 0, sizeof unit_twoway);
	(void)jstr_memmem_comp(&unit_twoway, find, strlen(find));
}

static void
unit_pipeline_reset(void)
{
	pipeline_set_workers(1);
	pipeline_start();
	pipeline_shutdown();
}


static void *
unit_wake_workers(void *unused)
{
	(void)unused;
	struct timespec ts = { 0, 5000000 };
	nanosleep(&ts, NULL);
	atomic_store(&unit_root.workers_done, pipeline_worker_count());
	atomic_store(&P.workers[0].exited_epoch, pipeline_root_epoch());
	return NULL;
}

int
main(void)
{
	unit_pipeline_reset();
	/* stop_grep closes grep_msg on shutdown; reopen it to drive C by hand. */
	CHECK(spsc_chan_init(&P.workers[0].grep_msg, P.workers[0].grep_msg_slots, PIPELINE_GREP_MSG_DEPTH) == 0);
	unit_root_init();
	/* A queued D batch must be drained while waiting for workers_done:
	 * otherwise a worker blocked on a full grep_msg queue stalls forever. */
	far_grep_msg_ty *pending = calloc(1, sizeof *pending);
	CHECK(pending != NULL);
	pending->kind = FAR_GREP_MATCH;
	pending->count = 1;
	pending->lines[0].owner = strdup("drained");
	CHECK(pending->lines[0].owner != NULL);
	CHECK(pipeline_grep_msg_send(0, pending) == 0);
	/* workers_done starts at zero, so ui_drain_root waits for the helper. */
	pthread_t wake;
	CHECK(pthread_create(&wake, NULL, unit_wake_workers, NULL) == 0);
	ui_drain_root(&unit_root);
	CHECK(pthread_join(wake, NULL) == 0);
	CHECK(atomic_load(&unit_root.cancel) == true);
	CHECK(pipeline_grep_msg_try_recv(0) == NULL);
	far_result_ty *res = calloc(1, sizeof *res);
	CHECK(pipeline_done_send(0, res) == 0);
	ui_drain_root(&unit_root);
	CHECK(pipeline_done_try_recv(0) == NULL);
	SPEC_SYMBOL(ui_drain_root);
	UNIT_DONE();
}
