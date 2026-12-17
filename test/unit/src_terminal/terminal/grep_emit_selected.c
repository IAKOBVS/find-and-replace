#include "unit_harness.h"
#include "../../../../src/terminal.c"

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
	memset(&G.grep_lines, 0, sizeof G.grep_lines);
	G.grep_lines.data = calloc(1, sizeof *G.grep_lines.data);
	G.grep_lines.data[0].fname = "hit.txt";
	G.grep_lines.data[0].fname_len = 7;
	G.grep_lines.data[0].line_num = 2;
	G.grep_lines.data[0].content = "ab";
	G.grep_lines.data[0].content_len = 2;
	G.grep_lines.size = 1;
	G.selected_line = 0; G.grep_matched = 0;

	char path[PATH_MAX]; UNIT_TMP(path, "cap");
	UNIT_CAPTURE_BEGIN(path);
	grep_emit_selected();
	UNIT_CAPTURE_END();
	char cap_buf[1024];
	CHECK(unit_read_file(path, cap_buf, sizeof cap_buf) > 0);
	CHECK(strstr(cap_buf, "hit.txt") != NULL);
	unlink(path);

	CHECK(G.grep_matched == 1);
	free(G.grep_lines.data); G.grep_lines.data = NULL; G.grep_lines.size = 0;
	SPEC_SYMBOL(grep_emit_selected);
	UNIT_DONE();
}
