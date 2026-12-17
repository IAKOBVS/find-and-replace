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
	jstr_ty buf = JSTR_INIT;
	unit_jset(&buf, "ab\nzz\nab\n");
	memset(&C, 0, sizeof C);
	C.gen = 2; C.find = malloc(3); memcpy(C.find, "ab", 3); C.find_len = 2;
	C.limit = (size_t)-1; C.ready = 1;
	jstr_memmem_comp(&C.twoway, C.find, C.find_len);
	sent_matches = 0; batch_n = 0; batch_files = 0;
	scan_content("f", 1, &buf);
	CHECK(sent_matches == 2 && batch_n == 2 && batch_files == 1);
	CHECK(batch[0].line_num == 1 && batch[1].line_num == 3);
	batch_discard(); cfg_clear(); unit_jfree(&buf);
	SPEC_SYMBOL(scan_content);
	UNIT_DONE();
}
