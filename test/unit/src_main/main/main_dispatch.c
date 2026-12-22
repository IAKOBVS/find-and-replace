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

static void
unit_main_run(int argc, char **argv, int expected)
{
	static int index;
	const int this_index = ++index;
	const char *label = argc > 1 ? argv[1] : "none";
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
		exit(far_main_disabled(argc, argv));
	}
	int status = 0;
	CHECK(pid > 0);
	if (pid > 0)
		CHECK(waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != expected) {
		fprintf(stderr, "case #%d %s: status=%d exited=%d code=%d expected=%d\n",
		        this_index, label, status, WIFEXITED(status),
		        WIFEXITED(status) ? WEXITSTATUS(status) : -1, expected);
		++unit_failures;
	}
}

int
main(void)
{
	char *v_none[] = { "far", NULL };
	char *v_find[] = { "far", "x", NULL };
	char *v_help[] = { "far", "-h", NULL };
	char *v_short[] = { "far", "-v", NULL };
	char *v_long[] = { "far", "--version", NULL };
	char *v_stdin[] = { "far", "x", "y", "-j1", NULL };
	char *v_attached[] = { "far", "x", "y", "-j2", NULL };
	char *v_separate[] = { "far", "x", "y", "-j", "2", NULL };
	char *v_bad_workers[] = { "far", "x", "y", "-j", "zz", NULL };
	char *v_missing_workers[] = { "far", "x", "y", "-j", NULL };
	char *v_inplace_stdin[] = { "far", "x", "y", "-j1", "-i", NULL };
	char *v_backup_stdin[] = { "far", "x", "y", "-j1", "-i.bak", NULL };
	char *v_recursive_stdin[] = { "far", "x", "y", "-j1", "-r", NULL };
	char *v_grep_stdin[] = { "far", "x", "y", "-j1", "--grep", NULL };
	char *v_grep_conflict[] = { "far", "x", "y", "-j1", "--grep", "-i", NULL };
	char *v_dash_stdin[] = { "far", "x", "y", "-j1", "-", NULL };
	char *v_unknown_flag[] = { "far", "x", "y", "-Q", NULL };
	char *v_unknown_long[] = { "far", "x", "y", "--nope", NULL };
	char *v_include_missing[] = { "far", "x", "y", "--include", NULL };
	char *v_exclude_missing[] = { "far", "x", "y", "--exclude", NULL };
	char *v_confirm_stdin[] = { "far", "x", "y", "-j1", "-c", NULL };
	char *v_grep_after_inplace[] = { "far", "x", "y", "-i", "--grep", NULL };

	unit_main_run(1, v_none, EXIT_FAILURE);
	unit_main_run(2, v_find, EXIT_FAILURE);
	unit_main_run(2, v_help, EXIT_SUCCESS);
	unit_main_run(2, v_short, EXIT_SUCCESS);
	unit_main_run(2, v_long, EXIT_SUCCESS);
	unit_main_run(4, v_stdin, EXIT_SUCCESS);
	unit_main_run(4, v_attached, EXIT_SUCCESS);
	unit_main_run(5, v_separate, EXIT_SUCCESS);
	unit_main_run(5, v_bad_workers, EXIT_FAILURE);
	unit_main_run(4, v_missing_workers, EXIT_FAILURE);
	unit_main_run(5, v_inplace_stdin, EXIT_FAILURE);
	unit_main_run(5, v_backup_stdin, EXIT_FAILURE);
	unit_main_run(5, v_recursive_stdin, EXIT_FAILURE);
	unit_main_run(5, v_grep_stdin, EXIT_FAILURE);
	unit_main_run(6, v_grep_conflict, 2);
	unit_main_run(5, v_dash_stdin, EXIT_SUCCESS);
	unit_main_run(4, v_unknown_flag, EXIT_FAILURE);
	unit_main_run(4, v_unknown_long, EXIT_FAILURE);
	unit_main_run(4, v_include_missing, EXIT_FAILURE);
	unit_main_run(4, v_exclude_missing, EXIT_FAILURE);
	unit_main_run(5, v_confirm_stdin, EXIT_FAILURE);
	unit_main_run(5, v_grep_after_inplace, 2);

	char path[PATH_MAX];
	char path2[PATH_MAX];
	char dir[PATH_MAX];
	char nested[PATH_MAX];
	UNIT_TMP(path, "dispatch-inplace");
	UNIT_TMP(path2, "dispatch-backup");
	UNIT_TMP(dir, "dispatch-dir");
	unit_write_file(path, "x\n", 2);
	unit_write_file(path2, "x\n", 2);
	(void)mkdir(dir, 0700);
	snprintf(nested, sizeof nested, "%s/nested", dir);
	unit_write_file(nested, "x\n", 2);

	char *v_file[] = { "far", "x", "y", "-j1", path, NULL };
	char *v_file_inplace[] = { "far", "x", "y", "-j1", "-i", path, NULL };
	char *v_file_backup[] = { "far", "x", "y", "-j1", "-i.bak", path2, NULL };
	char *v_dir[] = { "far", "x", "y", "-j1", "-r", dir, NULL };
	char *v_sep[] = { "far", "x", "y", "-j1", "--", path, NULL };
	char *v_include[] = { "far", "x", "y", "-j1", "--include", "*.txt", path, NULL };
	char *v_exclude[] = { "far", "x", "y", "-j1", "--exclude", "*.zzz", path, NULL };

	unit_main_run(5, v_file, EXIT_SUCCESS);
	unit_main_run(6, v_file_inplace, EXIT_SUCCESS);
	unit_main_run(6, v_file_backup, EXIT_SUCCESS);
	unit_main_run(5, v_dir, EXIT_SUCCESS);
	unit_main_run(6, v_sep, EXIT_SUCCESS);
	unit_main_run(7, v_include, EXIT_SUCCESS);
	unit_main_run(7, v_exclude, EXIT_SUCCESS);
	char *v_missing_file[] = { "far", "x", "y", "-j1", "/nonexistent-far-path", NULL };
	unit_main_run(5, v_missing_file, EXIT_FAILURE);

	char data[32];
	char backup[PATH_MAX];
	CHECK(unit_read_file(path, data, sizeof data) == 2 && memcmp(data, "y\n", 2) == 0);
	CHECK(unit_read_file(path2, data, sizeof data) == 2 && memcmp(data, "y\n", 2) == 0);
	snprintf(backup, sizeof backup, "%s.bak", path2);
	CHECK(unit_read_file(backup, data, sizeof data) > 0);
	unlink(path);
	unlink(path2);
	unlink(backup);
	unlink(nested);
	rmdir(dir);

	SPEC_SYMBOL(main);
	UNIT_DONE();
}
