#include "unit_harness.h"
#include "../../../../src/vim.c"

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
	size_t cursor = 0, active = 0;
	int redraw = 0, recompile = 0;
	unit_jset(&buf, "abc");
	vim_set_insert_mode(1);
	vim_handle_key('x', &buf, &cursor, &active, &redraw, &recompile, 1);
	CHECK(buf.size == 3);
	vim_set_insert_mode(0);
	vim_handle_key('i', &buf, &cursor, &active, &redraw, &recompile, 1);
	CHECK(vim_is_insert_mode() == 1);
	vim_set_insert_mode(0);
	vim_handle_key('d', &buf, &cursor, &active, &redraw, &recompile, 1);
	vim_handle_key('d', &buf, &cursor, &active, &redraw, &recompile, 1);
	CHECK(buf.size == 0);
	CHECK(cursor <= buf.size);
	unit_jset(&buf, "abc");
	cursor = 1;
	vim_set_insert_mode(0);
	vim_handle_key('d', &buf, &cursor, &active, &redraw, &recompile, 1);
	vim_handle_key('x', &buf, &cursor, &active, &redraw, &recompile, 1);
	CHECK(buf.size == 3);
	CHECK(vim_state() == VIM_NORMAL);
	vim_handle_key('d', &buf, &cursor, &active, &redraw, &recompile, 1);
	vim_handle_key('i', &buf, &cursor, &active, &redraw, &recompile, 1);
	CHECK(vim_is_insert_mode() == 0);
	CHECK(buf.size == 3);
	jstr_ty empty = JSTR_INIT;
	cursor = 0;
	active = 0;
	redraw = 0;
	vim_set_state(VIM_NORMAL);
	vim_handle_key('$', &empty, &cursor, &active, &redraw, &recompile, 1);
	CHECK(cursor == 0);
	CHECK(redraw == 1);
	unit_jfree(&empty);
	unit_jfree(&buf);
	SPEC_SYMBOL(vim_handle_key);
	UNIT_DONE();
}
