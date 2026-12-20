#include "unit_harness.h"
#define main far_main_disabled
#include "../../../../src/main.c"
#undef main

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
	file_ty f; memset(&f, 0, sizeof f);
	f.fname = "abc.txt"; f.fname_len = 7;
	jstr_ty buf = JSTR_INIT; unit_jset(&buf, "abc");
	CHECK(file_filter_pass(&f, &buf) == 1);
	unit_jset(&buf, "zzz");
	CHECK(file_filter_pass(&f, &buf) == 0);
	unit_jset(&buf, "zzz");
	G.have_include = 1;
	CHECK(jstr_re_comp(&G.include_re, "a.*", 0) == JSTR_RE_RET_NOERROR);
	f.fname = "zzz.txt";
	f.fname_len = 7;
	CHECK(file_filter_pass(&f, &buf) == 0);
	f.fname = "abc.txt";
	unit_jset(&buf, "abc");
	CHECK(file_filter_pass(&f, &buf) == 1);
	G.have_include = 0;
	jstr_re_free(&G.include_re);
	unit_jfree(&buf);
	SPEC_SYMBOL(file_filter_pass);
	UNIT_DONE();
}
