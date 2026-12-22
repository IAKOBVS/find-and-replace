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
	unit_twoway_init("ab");
	G.mode = MODE_COMPILED;
	G.cflags = 0;
	char err[256];
	CHECK(far_compile(&unit_twoway, "ab", 2, "x", 1, 1, err, sizeof err) == JSTR_RET_SUCC);
	G.mode |= MODE_USE_REGEX;
	CHECK(far_compile(&unit_twoway, "a.b", 3, "x", 1, 0, err, sizeof err) == JSTR_RET_SUCC);
	CHECK((G.mode & MODE_COMPILED) != 0);
	/* Invalid regex is reported through ERR_BUF. */
	G.mode |= MODE_USE_REGEX;
	err[0] = '\0';
	CHECK(far_compile(&unit_twoway, "[", 1, "x", 1, 1, err, sizeof err) == JSTR_RET_ERR);
	CHECK(err[0] != '\0');
	/* Replacement backreference beyond the find capture groups. */
	CHECK(far_compile(&unit_twoway, "a", 1, "\\1", 2, 1, err, sizeof err) == JSTR_RET_ERR);
	CHECK(strstr(err, "backreference") != NULL);
	CHECK(far_compile(&unit_twoway, "a", 1, "\\1", 2, 1, NULL, 0) == JSTR_RET_ERR);
	/* An escaped backslash is a literal pair, not a backreference. */
	CHECK(far_compile(&unit_twoway, "a", 1, "\\\\1", 3, 1, err, sizeof err) == JSTR_RET_SUCC);
	CHECK(far_compile(&unit_twoway, "(a)", 3, "\\\\2", 3, 1, err, sizeof err) == JSTR_RET_SUCC);
	/* Three backslashes: a literal backslash followed by a real backreference. */
	CHECK(far_compile(&unit_twoway, "\\(a\\)", 5, "\\\\\\1", 4, 1, err, sizeof err) == JSTR_RET_SUCC);
	jstr_re_free(&G.regex);
	G.mode = 0;
	SPEC_SYMBOL(far_compile);
	UNIT_DONE();
}
