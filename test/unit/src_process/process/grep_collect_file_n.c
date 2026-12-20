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
	memset(&G.grep_lines, 0, sizeof G.grep_lines);
	jstr_ty buf = JSTR_INIT;
	unit_jset(&buf, "ab\ncd\nab\n");
	unit_twoway_init("ab");
	grep_collect_file_n(&unit_twoway, &buf, "f", 1, "ab", 2, 1);
	CHECK(G.grep_lines.size == 1);
	CHECK(G.grep_lines.data[0].line_num == 1);
	CHECK(G.grep_lines.data[0].fname_len == 1);
	G.grep_lines.size = 0;
	G.mode |= MODE_USE_REGEX;
	CHECK(jstr_re_comp(&G.regex, "c.", G.cflags) == JSTR_RE_RET_NOERROR);
	grep_collect_file_n(&unit_twoway, &buf, "f", 1, "ab", 2, (size_t)-1);
	CHECK(G.grep_lines.size == 1);
	CHECK(G.grep_lines.data[0].line_num == 2);
	CHECK(G.grep_lines.data[0].match_off == 0);
	CHECK(G.grep_lines.data[0].match_len == 2);
	jstr_re_free(&G.regex);
	G.mode &= ~MODE_USE_REGEX;
	free(G.grep_lines.data); G.grep_lines.data = NULL;
	unit_jfree(&buf);
	SPEC_SYMBOL(grep_collect_file_n);
	UNIT_DONE();
}
