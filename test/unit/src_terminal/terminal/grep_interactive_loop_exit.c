#include "unit_harness.h"
#include "../../../../src/terminal.c"

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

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

int
main(void)
{
	char path[PATH_MAX];
	UNIT_TMP(path, "grep-loop-exit");
	/* Sweep editing/navigation keys, then Ctrl-C aborts the loop. */
	unit_write_file(path, "abc\177\033[D\033[C\033[A\033[B\t\033[Zxy\033[D\033[3~\025\003",
	                strlen("abc\177\033[D\033[C\033[A\033[B\t\033[Zxy\033[D\033[3~\025\003"));
	const int fd = open(path, O_RDONLY);
	CHECK(fd >= 0);
	const int old_in = dup(STDIN_FILENO);
	const int old_out = dup(STDOUT_FILENO);
	CHECK(old_in >= 0 && old_out >= 0);
	CHECK(dup2(fd, STDIN_FILENO) >= 0);
	close(fd);
	const int nullfd = open("/dev/null", O_WRONLY);
	CHECK(nullfd >= 0);
	CHECK(dup2(nullfd, STDOUT_FILENO) >= 0);
	close(nullfd);

	unit_root_init();
	memset(&unit_twoway, 0, sizeof unit_twoway);
	(void)jstr_memmem_comp(&unit_twoway, "a", 1);
	jstr_ty find = JSTR_INIT, files = JSTR_INIT, inc = JSTR_INIT, exc = JSTR_INIT;
	term_state = TERM_RAW;
	UNIT_EXPECT_EXIT(EXIT_FAILURE, {
		(void)grep_interactive_loop(&unit_twoway, &find, &files, &inc, &exc, &unit_root);
	});

	(void)dup2(old_in, STDIN_FILENO);
	(void)dup2(old_out, STDOUT_FILENO);
	close(old_in);
	close(old_out);
	unlink(path);
	SPEC_SYMBOL(grep_interactive_loop);
	UNIT_DONE();
}
