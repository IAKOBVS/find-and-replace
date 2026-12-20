#include "unit_harness.h"
#include "../../../../src/traverse.c"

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
	pipeline_set_workers(1);
	CHECK(pipeline_start() == 0);
	unit_root_init();
	far_path_stat_ty ps = {0};
	char path[PATH_MAX];
	UNIT_TMP(path, "traverse");
	unit_write_file(path, "x", 1);
	ps.path = path;
	CHECK(xstat(path, &ps.st) == 0);
	CHECK(traverse_emit(&unit_root, path, strlen(path), &ps.st, FAR_JOB_FILE, NULL) == JSTR_RET_SUCC);
	CHECK(unit_root.seq == 1);
	far_job_ty *job = pipeline_work_try_recv();
	CHECK(job != NULL && job->kind == FAR_JOB_FILE);
	if (job != NULL) { free(job->path); free(job); }
	atomic_store_explicit(&unit_root.cancel, true, memory_order_release);
	CHECK(traverse_emit(&unit_root, path, strlen(path), &ps.st, FAR_JOB_FILE, NULL) == JSTR_RET_ERR);
	CHECK(unit_root.seq == 1);
	CHECK(pipeline_work_try_recv() == NULL);
	CHECK(atomic_load_explicit(&unit_root.prod_errs, memory_order_relaxed) == 0);
	pipeline_shutdown();
	CHECK(traverse_emit(&unit_root, path, strlen(path), &ps.st, FAR_JOB_FILE, NULL) == JSTR_RET_ERR);
	CHECK(unit_root.seq == 1);
	unlink(path);
	SPEC_SYMBOL(traverse_emit);
	UNIT_DONE();
}
