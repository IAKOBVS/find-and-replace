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
	unit_root_init();
	unit_root.kind = FAR_ROOT_FILE;
	unit_args.find = "x";
	unit_args.find_len = 1;
	unit_args.rplc = "y";
	unit_args.rplc_len = 1;
	char path[PATH_MAX];
	UNIT_TMP(path, "traverse-thread");
	unit_write_file(path, "x\n", 2);
	unit_root.path = path;
	CHECK(xstat(path, &unit_root.st) == 0);
	pipeline_set_workers(1);
	G.mode = MODE_QUIET;
	CHECK(pipeline_run(&unit_root) == JSTR_RET_SUCC);
	pipeline_shutdown();
	CHECK(unit_root.seq == 1);
	unlink(path);
	SPEC_SYMBOL(traverse_thread);
	SPEC_SYMBOL(traverse_thread);
	UNIT_DONE();
}
