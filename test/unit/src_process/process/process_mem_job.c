#include "unit_harness.h"
#include "../../../../src/process.c"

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
	jstr_ty content = JSTR_INIT;
	unit_jset(&content, "ab\n");
	file_ty f;
	memset(&f, 0, sizeof f);
	f.fname = "mem";
	f.fname_len = 3;
	f.content = content;
	unit_twoway_init("zz");
	G.mode = MODE_COMPILED;
	G.output_mode = OUT_STDOUT;
	G.n = 1;
	jstr_ty *buf = NULL;
	process_result_ty res;
	memset(&res, 0, sizeof res);
	CHECK(process_mem_job(&unit_twoway, &buf, &f, "zz", 2, "Y", 1, &res) == JSTR_RET_SUCC);
	CHECK(res.err == 0 && res.report == 0);
	if (buf) unit_jfree(buf);
	unit_jfree(&content);

	char path[PATH_MAX];
	char bak[PATH_MAX];
	char data[16];
	UNIT_TMP(path, "mem-job");
	snprintf(bak, sizeof bak, "%s.bak", path);
	unit_write_file(path, "ab\n", 3);
	file_ty g;
	memset(&g, 0, sizeof g);
	g.fname = path;
	g.fname_len = strlen(path);
	g.content_size = 3;
	g.st_mode = 0600;
	G.output_mode = OUT_INPLACE;
	jstr_ty *buf2 = NULL;
	process_result_ty res2;
	memset(&res2, 0, sizeof res2);
	CHECK(process_mem_job(&unit_twoway, &buf2, &g, "a", 1, "X", 1, &res2) == JSTR_RET_SUCC);
	CHECK(res2.err == 0 && res2.report == 1);
	CHECK(unit_read_file(path, data, sizeof data) == 3 && memcmp(data, "Xb\n", 3) == 0);
	if (buf2) unit_jfree(buf2);

	unit_write_file(path, "ab\n", 3);
	G.output_mode = OUT_BACKUP;
	G.bak_suffix = ".bak";
	G.bak_suffix_len = 4;
	jstr_ty *buf3 = NULL;
	process_result_ty res3;
	memset(&res3, 0, sizeof res3);
	CHECK(process_mem_job(&unit_twoway, &buf3, &g, "a", 1, "X", 1, &res3) == JSTR_RET_SUCC);
	CHECK(res3.err == 0 && res3.report == 1);
	CHECK(unit_read_file(bak, data, sizeof data) == 3 && memcmp(data, "ab\n", 3) == 0);
	if (buf3) unit_jfree(buf3);
	unlink(path);
	unlink(bak);
	SPEC_SYMBOL(process_mem_job);
	UNIT_DONE();
}
