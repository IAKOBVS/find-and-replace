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
	char path[PATH_MAX]; UNIT_TMP(path, "confirm-keys");
	jstr_ty f = JSTR_INIT, r = JSTR_INIT, fl = JSTR_INIT, files = JSTR_INIT, inc = JSTR_INIT, exc = JSTR_INIT, bak = JSTR_INIT;
	unit_root_init();
	const char keys[] = "abc\177\033[D\033[C\033[A\033[B\t\033[Z\033[3~\025\004";
	unit_write_file(path, keys, sizeof keys - 1);
	term_size_dirty = 0;
	cached_rows = 24;
	cached_cols = 80;
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		int fd = open(path, O_RDONLY);
		int old_fd = dup(STDIN_FILENO);
		if (fd >= 0 && old_fd >= 0)
			(void)dup2(fd, STDIN_FILENO);
		if (fd >= 0) close(fd);
		(void)confirm_interactive_loop(&unit_twoway, &f, &r, &fl, &files, &inc, &exc, &bak);
		(void)old_fd;
	});
	unlink(path);
	SPEC_SYMBOL(confirm_interactive_loop);
	UNIT_DONE();
}
