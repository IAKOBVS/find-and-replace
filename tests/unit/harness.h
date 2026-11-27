/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2023-2026 James Tirta Halim <tirtajames45 at gmail dot com> */

#ifndef FAR_UNIT_HARNESS_H
#define FAR_UNIT_HARNESS_H

#include "../../include/common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sys/wait.h>
#include <unistd.h>

global_ty G;

static int unit_failures;
static int unit_capture_fd = -1;

#define UNIT_TMP(path, name)                                                   \
	do {                                                                   \
		snprintf((path), PATH_MAX, "/tmp/far-unit-%ld-%s",               \
		         (long)getpid(), (name));                              \
	} while (0)

#define UNIT_CAPTURE_BEGIN(path)                                               \
	do {                                                                   \
		fflush(stdout);                                                \
		unit_capture_fd = dup(STDOUT_FILENO);                           \
		CHECK(unit_capture_fd >= 0);                                   \
		int unit_out_fd = open((path), O_WRONLY | O_CREAT | O_TRUNC,    \
		                       0600);                                  \
		CHECK(unit_out_fd >= 0);                                       \
		if (unit_out_fd >= 0) {                                        \
			CHECK(dup2(unit_out_fd, STDOUT_FILENO) >= 0);           \
			close(unit_out_fd);                                    \
		}                                                              \
	} while (0)

#define UNIT_CAPTURE_END()                                                     \
	do {                                                                   \
		fflush(stdout);                                                \
		if (unit_capture_fd >= 0) {                                    \
			CHECK(dup2(unit_capture_fd, STDOUT_FILENO) >= 0);       \
			close(unit_capture_fd);                                \
			unit_capture_fd = -1;                                  \
		}                                                              \
	} while (0)

static size_t
unit_read_file(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0 || cap == 0)
		return 0;
	ssize_t n = read(fd, buf, cap - 1);
	close(fd);
	if (n < 0)
		return 0;
	buf[n] = '\0';
	return (size_t)n;
}

static void
unit_write_file(const char *path, const char *data, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return;
	if (len > 0)
		(void)!write(fd, data, len);
	close(fd);
}

#define UNIT_EXPECT_EXIT(expected, body)                                       \
	do {                                                                   \
		pid_t unit_pid = fork();                                       \
		if (unit_pid == 0) {                                           \
			body;                                                  \
			_exit(0);                                              \
		}                                                              \
		int unit_status = 0;                                           \
		CHECK(unit_pid > 0);                                           \
		if (unit_pid > 0)                                              \
			CHECK(waitpid(unit_pid, &unit_status, 0) == unit_pid); \
		CHECK(WIFEXITED(unit_status));                                 \
		CHECK(WEXITSTATUS(unit_status) == (expected));                 \
	} while (0)

#define CHECK(cond)                                                            \
	do {                                                                   \
		if (!(cond)) {                                                 \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			++unit_failures;                                       \
		}                                                              \
	} while (0)

#define SECTION(name) ((void)0)

#define SPEC_SYMBOL(fn)                                                        \
	do {                                                                   \
		CHECK((void *)(&(fn)) != NULL);                                \
	} while (0)

static unsigned long unit_rng_state = 0x9e3779b97f4a7c15UL;

static unsigned long
unit_rng_next(void)
{
	unit_rng_state ^= unit_rng_state << 13;
	unit_rng_state ^= unit_rng_state >> 7;
	unit_rng_state ^= unit_rng_state << 17;
	return unit_rng_state;
}

#define UNIT_DONE()                                                            \
	do {                                                                   \
		if (unit_failures != 0)                                        \
			return 1;                                              \
		puts("PASS");                                                  \
		return 0;                                                      \
	} while (0)

#endif
