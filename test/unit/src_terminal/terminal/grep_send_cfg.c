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
	unit_pipeline_reset();
	jstr_ty find = JSTR_INIT, files = JSTR_INIT, inc = JSTR_INIT, exc = JSTR_INIT;
	unit_jset(&find, "ab");
	G.mode = MODE_USE_REGEX; G.cflags = 1; G.eflags = 2;
	grep_send_cfg(GREP_CFG_UPDATE, 5, 9, &find, &files, &inc, &exc);
	grep_cfg_ty *cfg = pipeline_grep_cfg_recv(0);
	CHECK(cfg != NULL && cfg->kind == GREP_CFG_UPDATE && cfg->gen == 5);
	CHECK(cfg->limit == 9 && cfg->use_regex == 1 && cfg->cflags == 1);
	CHECK(cfg->find != NULL && strcmp(cfg->find, "ab") == 0);
	free(cfg->find); free(cfg->files); free(cfg->include); free(cfg->exclude); free(cfg);
	unit_jfree(&find); unit_jfree(&files); unit_jfree(&inc); unit_jfree(&exc);
	SPEC_SYMBOL(grep_send_cfg);
	UNIT_DONE();
}
