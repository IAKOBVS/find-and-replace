#include "unit_harness.h"
#include "../../../../src/grep_worker.c"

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
	grep_cfg_ty msg; memset(&msg, 0, sizeof msg);
	msg.gen = 7; msg.find = malloc(3); memcpy(msg.find, "ab", 3); msg.find_len = 2;
	msg.files = malloc(3); memcpy(msg.files, "xy", 3); msg.files_len = 2;
	msg.limit = 4;
	cfg_compile(&msg);
	CHECK(C.gen == 7 && C.ready == 1 && C.find_len == 2 && C.limit == 4);
	CHECK(msg.find == NULL && msg.files == NULL);
	CHECK(cfg_accept("xy", 2) == 1 && cfg_accept("zz", 2) == 0);

	/* An include regex that does not compile leaves have_inc clear. */
	memset(&msg, 0, sizeof msg);
	msg.find = strdup("ab"); msg.find_len = 2;
	msg.include = strdup("["); msg.include_len = 1;
	cfg_compile(&msg);
	CHECK(C.have_inc == 0);

	/* Valid include/exclude compile and set their flags. */
	memset(&msg, 0, sizeof msg);
	msg.find = strdup("ab"); msg.find_len = 2;
	msg.include = strdup("a.*"); msg.include_len = 3;
	msg.exclude = strdup("z+"); msg.exclude_len = 2;
	cfg_compile(&msg);
	CHECK(C.have_inc == 1 && C.have_exc == 1);

	/* A second snapshot frees the compiled include/exclude regexes. */
	memset(&msg, 0, sizeof msg);
	msg.find = strdup("ab"); msg.find_len = 2;
	msg.include = strdup("b"); msg.include_len = 1;
	cfg_compile(&msg);
	CHECK(C.have_inc == 1 && C.have_exc == 0);

	/* In regex mode an invalid find leaves the worker not-ready. */
	memset(&msg, 0, sizeof msg);
	msg.find = strdup("["); msg.find_len = 1;
	msg.use_regex = 1;
	cfg_compile(&msg);
	CHECK(C.ready == 0);

	cfg_clear();
	SPEC_SYMBOL(cfg_compile);
	UNIT_DONE();
}
