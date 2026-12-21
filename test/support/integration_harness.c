/* SPDX-License-Identifier: MIT */

#include "integration_case.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

const char *far_integration_root;
int integration_failures;
int integration_argc;
char **integration_argv;

static char *
far_read_result(const char *path)
{
	static char buf[512];
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return NULL;
	ssize_t n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if (n <= 0)
		return NULL;
	buf[n] = '\0';
	char *end = strpbrk(buf, "\r\n");
	if (end != NULL)
		*end = '\0';
	return buf;
}

static void
far_write_result(const char *dir, const char *text)
{
	char path[FAR_TEST_PATH_MAX];
	snprintf(path, sizeof path, "%s/result", dir);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return;
	(void)!write(fd, text, strlen(text));
	close(fd);
}

int
far_shell_case(const char *name, const char *script)
{
	char dir[FAR_TEST_PATH_MAX];
	char script_path[FAR_TEST_PATH_MAX];
	char result[FAR_TEST_PATH_MAX];

	if (far_integration_root == NULL)
		return 1;
	snprintf(dir, sizeof dir, "%s/%s", far_integration_root, name);
	if (mkdir(dir, 0700) != 0 && errno != EEXIST)
		return 1;
	snprintf(script_path, sizeof script_path, "%s/case.sh", dir);
	snprintf(result, sizeof result, "%s/result", dir);

	int fd = open(script_path, O_WRONLY | O_CREAT | O_TRUNC, 0700);
	if (fd < 0)
		return 1;
	size_t len = strlen(script);
	ssize_t written = write(fd, script, len);
	close(fd);
	if (written < 0 || (size_t)written != len)
		return 1;

	pid_t pid = fork();
	if (pid < 0)
		return 1;
	if (pid == 0) {
		char out_path[FAR_TEST_PATH_MAX];
		snprintf(out_path, sizeof out_path, "%s/stdout", dir);
		int out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (out_fd >= 0) {
			(void)!dup2(out_fd, STDOUT_FILENO);
			(void)!dup2(out_fd, STDERR_FILENO);
			close(out_fd);
		}
		execl("/bin/sh", "sh", script_path, dir, (char *)NULL);
		_exit(127);
	}

	int status = 0;
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (far_read_result(result) == NULL)
		far_write_result(dir, "FAIL: test exited with error");
	char *value = far_read_result(result);
	return value != NULL && strncmp(value, "PASS", 4) == 0 ? 0 : 1;
}

static void
far_export_env(const char *argv0)
{
	char path[FAR_TEST_PATH_MAX];
	char dir[FAR_TEST_PATH_MAX];
	char probe[FAR_TEST_PATH_MAX];
	struct stat st;

	if (argv0 == NULL || realpath(argv0, path) == NULL)
		return;
	snprintf(dir, sizeof dir, "%s", path);
	for (;;) {
		char *slash = strrchr(dir, '/');
		if (slash == NULL || slash == dir)
			return;
		*slash = '\0';
		snprintf(probe, sizeof probe, "%s/build.py", dir);
		if (stat(probe, &st) != 0)
			continue;
		snprintf(probe, sizeof probe, "%s/test/support/lib.sh", dir);
		if (stat(probe, &st) != 0)
			continue;
		setenv("FAR_TEST_ROOT", dir, 0);
		snprintf(probe, sizeof probe, "%s/test/build/support/pty_drive", dir);
		setenv("FAR_PTY_DRIVE", probe, 0);
		snprintf(probe, sizeof probe, "%s/test/build/support/pty_drive_selftest", dir);
		setenv("FAR_PTY_DRIVE_SELFTEST", probe, 0);
		snprintf(probe, sizeof probe, "%s/test/build/pipeline_bin", dir);
		setenv("FAR_PIPELINE_BIN_DIR", probe, 0);
		return;
	}
}

static int
far_case_count(const far_case_entry_ty *cases)
{
	int count = 0;
	while (cases[count].name != NULL)
		++count;
	return count;
}

static int
far_is_skipped(const char *name)
{
	const char *skip = getenv("FAR_SKIP_TESTS");
	if (skip == NULL || *skip == '\0')
		return 0;
	size_t len = strlen(name);
	const char *p = skip;
	while (*p != '\0') {
		while (*p == ' ' || *p == '\t')
			++p;
		const char *start = p;
		while (*p != '\0' && *p != ' ' && *p != '\t')
			++p;
		if ((size_t)(p - start) == len && strncmp(start, name, len) == 0)
			return 1;
	}
	return 0;
}

static int
far_max_jobs(void)
{
	const char *value = getenv("FAR_MAX_JOBS");
	int jobs = value == NULL ? 64 : atoi(value);
	return jobs > 0 ? jobs : 1;
}

static void
far_remove_tree(const char *path)
{
	char command[2 * FAR_TEST_PATH_MAX];
	snprintf(command, sizeof command, "rm -rf '%s'", path);
	int status = system(command);
	(void)status;
}

static void
far_poll_results(const far_case_entry_ty *cases, pid_t *pids, int *live,
                 int *passed, int *failed)
{
	struct timespec delay = { 0, 50000000 };
	while (*live > 0) {
		int progressed = 0;
		for (int i = 0; i < far_case_count(cases); ++i) {
			if (pids[i] <= 0)
				continue;
			char dir[FAR_TEST_PATH_MAX];
			char result[FAR_TEST_PATH_MAX];
			snprintf(dir, sizeof dir, "%s/%s", far_integration_root, cases[i].name);
			snprintf(result, sizeof result, "%s/result", dir);
			char *value = far_read_result(result);
			if (value == NULL) {
				int status = 0;
				pid_t rc = waitpid(pids[i], &status, WNOHANG);
				if (rc == pids[i]) {
					far_write_result(dir, "FAIL: no result written");
					value = far_read_result(result);
				}
			}
			if (value == NULL)
				continue;
			pids[i] = 0;
			--*live;
			++progressed;
			if (strncmp(value, "PASS", 4) == 0) {
				printf("\033[32mPASS\033[0m %s\n", cases[i].name);
				++*passed;
			} else {
				printf("\033[31mFAIL\033[0m %s (%s)\n", cases[i].name, value + (strncmp(value, "FAIL: ", 6) == 0 ? 6 : 0));
				++*failed;
			}
		}
		fflush(stdout);
		if (*live > 0 && !progressed)
			nanosleep(&delay, NULL);
	}
}

int
far_run_cases(const char *suite, int argc, char **argv)
{
	static char root[] = "/tmp/tmp.XXXXXXXX";
	far_export_env(argc > 0 ? argv[0] : NULL);
	char *created = mkdtemp(root);
	if (created == NULL) {
		perror("mkdtemp");
		return 1;
	}
	far_integration_root = created;

	int count = far_case_count(far_cases);
	pid_t *pids = calloc((size_t)count, sizeof *pids);
	if (pids == NULL) {
		far_remove_tree(created);
		return 1;
	}

	const char *selector = argc > 1 ? argv[1] : NULL;
	if (selector != NULL) {
		integration_argc = argc > 2 ? argc - 2 : 0;
		integration_argv = argc > 2 ? argv + 2 : NULL;
	}

	/* Coverage tooling only: run cases in this process so gcov counters from
	 * the case body reach the .gcda files. The normal path forks and then
	 * _exit()s, which skips gcov's atexit dump. */
	if (getenv("FAR_CASES_INPROCESS") != NULL) {
		int inproc_passed = 0;
		int inproc_failed = 0;
		printf("\n=== %s (in-process) ===\n\n", suite);
		for (int i = 0; i < count; ++i) {
			if (selector != NULL && strcmp(far_cases[i].suite, selector) != 0)
				continue;
			if (far_is_skipped(far_cases[i].name)) {
				printf("SKIP %s (sanitizer-incompatible)\n", far_cases[i].name);
				continue;
			}
			integration_failures = 0;
			const int rc = far_cases[i].fn(argc, argv);
			if (rc == 0) {
				printf("\033[32mPASS\033[0m %s\n", far_cases[i].name);
				++inproc_passed;
			} else {
				printf("\033[31mFAIL\033[0m %s\n", far_cases[i].name);
				++inproc_failed;
			}
			fflush(stdout);
		}
		printf("\n=== %s: %d passed, %d failed ===\n", suite, inproc_passed, inproc_failed);
		fflush(stdout);
		free(pids);
		far_remove_tree(created);
		far_integration_root = NULL;
		return inproc_failed == 0 ? 0 : 1;
	}

	int launched = 0;
	int live = 0;
	int passed = 0;
	int failed = 0;
	printf("\n=== %s ===\n\n", suite);
	for (int i = 0; i < count; ++i) {
		if (selector != NULL && strcmp(far_cases[i].suite, selector) != 0)
			continue;
		if (far_is_skipped(far_cases[i].name)) {
			printf("SKIP %s (sanitizer-incompatible)\n", far_cases[i].name);
			continue;
		}
		while (live >= far_max_jobs()) {
			far_poll_results(far_cases, pids, &live, &passed, &failed);
		}
		pid_t pid = fork();
		if (pid == 0) {
			char dir[FAR_TEST_PATH_MAX];
			snprintf(dir, sizeof dir, "%s/%s", created, far_cases[i].name);
			if (mkdir(dir, 0700) != 0 && errno != EEXIST)
				far_write_result(dir, "FAIL: could not create case directory");
			integration_failures = 0;
			int rc = far_cases[i].fn(argc, argv);
			char result[FAR_TEST_PATH_MAX];
			snprintf(result, sizeof result, "%s/result", dir);
			if (far_read_result(result) == NULL)
				far_write_result(dir, rc == 0 ? "PASS" : "FAIL: test function failed");
			_exit(0);
		}
		if (pid < 0) {
			char dir[FAR_TEST_PATH_MAX];
			snprintf(dir, sizeof dir, "%s/%s", created, far_cases[i].name);
			far_write_result(dir, "FAIL: fork failed");
			++failed;
			continue;
		}
		pids[i] = pid;
		++launched;
		++live;
	}
	far_poll_results(far_cases, pids, &live, &passed, &failed);
	printf("\n=== %s: %d passed, %d failed ===\n", suite, passed, failed);
	fflush(stdout);
	free(pids);
	far_remove_tree(created);
	far_integration_root = NULL;
	(void)launched;
	return failed == 0 ? 0 : 1;
}
