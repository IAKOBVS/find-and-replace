#include "unit_harness.h"
#define main far_main_disabled
#include "../../../../src/main.c"
#undef main

#include "../../include/io.h"
#include "../../include/pipeline.h"
#include "../../include/process.h"
#include "../../include/procfs.h"
#include "../../include/spsc.h"
#include "../../include/ui.h"
#include "../../include/vim.h"

/* Run far_main_disabled with MODE pre-set, as if the mode had changed after
 * the per-flag conflict checks. */
static void
unit_main_run_mode(int argc, char **argv, unsigned int mode, int expected)
{
	pid_t pid = fork();
	if (pid == 0) {
		int fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			(void)dup2(fd, STDIN_FILENO);
			(void)dup2(fd, STDOUT_FILENO);
			(void)dup2(fd, STDERR_FILENO);
			if (fd > STDERR_FILENO)
				close(fd);
		}
		G.mode = mode;
		exit(far_main_disabled(argc, argv));
	}
	int status = 0;
	CHECK(pid > 0);
	if (pid > 0)
		CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status));
	CHECK(WEXITSTATUS(status) == expected);
}

int
main(void)
{
	char path[PATH_MAX];
	UNIT_TMP(path, "late-grep-conflict");
	unit_write_file(path, "x\n", 2);

	/* No -i/-c/--grep on the command line, so the early per-flag checks
	 * never run; the defensive check after the argv loop must reject the
	 * already-inconsistent mode. */
	char *v_confirm[] = { "far", "x", "y", path, NULL };
	unit_main_run_mode(4, v_confirm, MODE_GREP | MODE_CONFIRM, 2);

	unlink(path);
	SPEC_SYMBOL(main);
	UNIT_DONE();
}
