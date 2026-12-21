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
	memset(&C, 0, sizeof C);
	C.gen = 7;
	batch_n = 0; batch_files = 0;
	send_one_match("f", 1, 9, "abc", 3, 10, 10, 1);
	CHECK(batch_n == 1 && batch_files == 1);
	CHECK(batch[0].line_num == 9 && batch[0].content_len == 3);
	CHECK(batch[0].match_off == 0 && batch[0].match_len == 3);
	CHECK(memcmp(batch[0].owner, "f\0abc", 5) == 0);
	/* Match offset past the end is clamped to the start of the line. */
	send_one_match("f", 1, 10, "abc", 3, 99, 99, 1);
	CHECK(batch_n == 2);
	CHECK(batch[1].match_off == 0 && batch[1].match_len == 3);
	/* Match length past the end is clamped to the remaining bytes. */
	send_one_match("f", 1, 11, "abc", 3, 1, 99, 1);
	CHECK(batch_n == 3);
	CHECK(batch[2].match_off == 1 && batch[2].match_len == 2);
	batch_discard();
	SPEC_SYMBOL(send_one_match);
	UNIT_DONE();
}
