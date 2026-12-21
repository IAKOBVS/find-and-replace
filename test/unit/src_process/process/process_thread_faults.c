#include "unit_harness.h"
#include <stdlib.h>
#include "../../../../include/pipeline.h"

static int unit_fail_malloc_at = -1;
static int unit_malloc_calls;

static void *
unit_malloc(size_t size)
{
	if (unit_fail_malloc_at >= 0 && unit_malloc_calls++ == unit_fail_malloc_at)
		return NULL;
	return malloc(size);
}

#define malloc unit_malloc
#define pipeline_root_get unit_root_get
#define pipeline_root_epoch unit_root_epoch
#define pipeline_stopping unit_stopping
#define pipeline_worker_count unit_worker_count
#define pipeline_work_try_recv unit_work_try_recv
#define pipeline_done_send unit_done_send

root_ctx_ty *unit_root_get(void);
unsigned long unit_root_epoch(void);
int unit_stopping(void);
size_t unit_worker_count(void);
far_job_ty *unit_work_try_recv(void);
int unit_done_send(size_t worker, far_result_ty *res);

#include "../../../../src/process.c"

#undef malloc
#undef pipeline_root_get
#undef pipeline_root_epoch
#undef pipeline_stopping
#undef pipeline_worker_count
#undef pipeline_work_try_recv
#undef pipeline_done_send

static root_ctx_ty unit_root;
static far_job_ty *unit_job;
static int unit_root_mode;
static int unit_root_calls;
static int unit_jobs_left;
static int unit_done_fail;

static void
unit_root_init(void)
{
	memset(&unit_root, 0, sizeof unit_root);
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

root_ctx_ty *
unit_root_get(void)
{
	if (unit_root_mode == 1)
		return &unit_root;
	++unit_root_calls;
	if (unit_root_calls == 1)
		return &unit_root;
	return NULL;
}

unsigned long
unit_root_epoch(void)
{
	return 1;
}

int
unit_stopping(void)
{
	return unit_root_mode == 0 && unit_root_calls >= 2;
}

size_t
unit_worker_count(void)
{
	return 1;
}

far_job_ty *
unit_work_try_recv(void)
{
	if (unit_jobs_left > 0) {
		--unit_jobs_left;
		return unit_job;
	}
	return NULL;
}

int
unit_done_send(size_t worker, far_result_ty *res)
{
	(void)worker;
	(void)res;
	return unit_done_fail ? -1 : 0;
}

static far_job_ty *
unit_job_new(void)
{
	far_job_ty *job = malloc(sizeof *job);
	CHECK(job != NULL);
	if (job == NULL)
		return NULL;
	memset(job, 0, sizeof *job);
	job->kind = (far_job_kind_ty)99;
	job->root = &unit_root;
	return job;
}

int
main(void)
{
	unit_root_init();

	/* Root changes between the load and the epoch check: line 705. */
	unit_root_mode = 0;
	unit_root_calls = 0;
	process_thread((void *)0);
	CHECK(unit_root_calls == 3);

	/* Unknown job kind, then the scratch buffer allocation fails: 755-757, 762. */
	unit_root_mode = 1;
	unit_job = unit_job_new();
	unit_jobs_left = 1;
	unit_done_fail = 0;
	unit_fail_malloc_at = 0;
	unit_malloc_calls = 0;
	UNIT_EXPECT_EXIT(EXIT_FAILURE, { (void)process_thread((void *)0); });
	unit_fail_malloc_at = -1;
	free(unit_job);

	/* Unknown job kind, then publishing the result fails: 755-757, 769. */
	unit_job = unit_job_new();
	unit_jobs_left = 1;
	unit_done_fail = 1;
	UNIT_EXPECT_EXIT(EXIT_FAILURE, { (void)process_thread((void *)0); });
	free(unit_job);

	SPEC_SYMBOL(process_thread);
	UNIT_DONE();
}
