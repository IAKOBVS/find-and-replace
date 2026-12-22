#include "unit_harness.h"

#include <stdlib.h>
#include <threads.h>

static void *(*unit_real_calloc)(size_t, size_t) = calloc;
static size_t unit_calloc_calls;
static size_t unit_calloc_fail_at;

static void *
unit_calloc(size_t count, size_t size)
{
	if (++unit_calloc_calls == unit_calloc_fail_at)
		return NULL;
	return unit_real_calloc(count, size);
}

static int (*unit_real_thrd_create)(thrd_t *, int (*)(void *), void *) = thrd_create;
static size_t unit_thrd_create_calls;
static size_t unit_thrd_create_fail_at;

static int
unit_thrd_create(thrd_t *thread, int (*fn)(void *), void *arg)
{
	if (++unit_thrd_create_calls == unit_thrd_create_fail_at)
		return thrd_error;
	return unit_real_thrd_create(thread, fn, arg);
}

#define calloc unit_calloc
#define thrd_create unit_thrd_create
#include "../../../../src/pipeline.c"
#undef thrd_create
#undef calloc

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

static void
unit_clear_faults(void)
{
	unit_calloc_calls = 0;
	unit_calloc_fail_at = 0;
	unit_thrd_create_calls = 0;
	unit_thrd_create_fail_at = 0;
}

static void
unit_heap_alloc_failure(void)
{
	unit_clear_faults();
	pipeline_set_workers(9);
	unit_calloc_fail_at = 2;
	CHECK(pipeline_start() == -1);
	CHECK(P.workers == NULL);
	CHECK(P.worker_count == 0);
	CHECK(unit_thrd_create_calls == 0);
	unit_clear_faults();
}

static void
unit_worker_count_overflow(void)
{
	unit_pipeline_reset();
	pipeline_set_workers((size_t)-1);
	CHECK(pipeline_start() == -1);
	CHECK(pipe_life == PIPE_STOPPED);
	pipeline_set_workers(1);
	CHECK(pipeline_start() == 0);
	pipeline_shutdown();
}

static void
unit_thread_failure(size_t fail_at)
{
	unit_clear_faults();
	pipeline_set_workers(2);
	unit_thrd_create_fail_at = fail_at;
	CHECK(pipeline_start() == -1);
	CHECK(unit_thrd_create_calls == fail_at);
	CHECK(P.worker_count == 0);
	unit_clear_faults();
}


int
main(void)
{
	unit_heap_alloc_failure();
	unit_thread_failure(1);
	unit_thread_failure(2);
	unit_thread_failure(3);
	unit_thread_failure(4);
	unit_thread_failure(5);
	unit_thread_failure(6);
	pipeline_set_workers(1);
	CHECK(pipeline_start() == 0);
	CHECK(pipeline_start() == 0);
	pipeline_shutdown();
	unit_worker_count_overflow();
	SPEC_SYMBOL(pipeline_start);
	UNIT_DONE();
}
