#include "unit_harness.h"
#include "../../../../src/pipeline.c"

static void *
unit_noop_thread(void *arg)
{
	(void)arg;
	return NULL;
}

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


int
main(void)
{
	memset(&P, 0, sizeof P);
	P.workers = static_workers;
	P.worker_count = 1;
	unit_pipe_worker_init(0);
	unit_root_init();
	unit_args.confirm_phase = CONFIRM_SCAN;
	far_result_ty res; memset(&res, 0, sizeof res);
	res.kind = FAR_RES_EOS;
	res.pr.err = 1;
	int failed = 0, canceled = 0;
	process_result(&res, &unit_root, &failed, &canceled);
	CHECK(failed == 1 && canceled == 1);
	CHECK(atomic_load(&unit_root.cancel) == true);
	memset(&res, 0, sizeof res);
	res.kind = FAR_RES_DATA;
	res.pr.err = 1;
	failed = 0;
	process_result(&res, &unit_root, &failed, &canceled);
	CHECK(failed == 0 && canceled == 1);
	CHECK(unit_args.err_count == 0);
	SPEC_SYMBOL(process_result);
	UNIT_DONE();
}
