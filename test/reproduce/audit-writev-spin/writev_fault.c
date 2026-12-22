/* SPDX-License-Identifier: MIT */
/*
 * LD_PRELOAD fault injector for writev(2), used by repro.sh.
 *
 * Default mode: the first two-iovec writev whose second iovec has length 0
 * is turned into a partial write of iov[0].iov_len - 1 bytes. This leaves
 * exactly one byte pending in jstr_io_writefilefd_len's loop.
 *
 * WRITEV_FAULT_ZERO=1: every writev that still has bytes pending is made to
 * return 0, which models the "write returns 0" fault for the writev path.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

static ssize_t (*real_writev)(int, const struct iovec *, int);
static int injected;
static int zero_mode;
static unsigned long zero_calls;

static void
log_line(const char *text)
{
	size_t len = strlen(text);
	(void)!write(2, text, len);
}

ssize_t
writev(int fd, const struct iovec *iov, int iovcnt)
{
	char msg[160];
	if (real_writev == NULL) {
		real_writev = (ssize_t (*)(int, const struct iovec *, int))dlsym(RTLD_NEXT, "writev");
		const char *mode = getenv("WRITEV_FAULT_ZERO");
		zero_mode = mode != NULL && *mode != '\0' && strcmp(mode, "0") != 0;
	}
	if (zero_mode && fd > 2 && iovcnt >= 1 && iov[0].iov_len > 0) {
		if (!injected) {
			injected = 1;
			snprintf(msg, sizeof msg, "writev-fault: injected zero-byte write of %zu (second iovec len 0)\n", iov[0].iov_len);
			log_line(msg);
		}
		return 0;
	}
	if (!injected && fd > 2 && iovcnt == 2 && iov[0].iov_len > 1 && iov[1].iov_len == 0) {
		injected = 1;
		struct iovec partial = { iov[0].iov_base, iov[0].iov_len - 1 };
		ssize_t w = real_writev(fd, &partial, 1);
		snprintf(msg, sizeof msg, "writev-fault: injected partial write %zd of %zu (second iovec len 0)\n", w, iov[0].iov_len);
		log_line(msg);
		return w;
	}
	ssize_t w = real_writev(fd, iov, iovcnt);
	if (injected && w == 0 && iovcnt <= 1) {
		++zero_calls;
		if (zero_calls == 1 || zero_calls % 1000000 == 0) {
			snprintf(msg, sizeof msg, "writev-fault: zero-progress writev #%lu (iovcnt=%d)\n", zero_calls, iovcnt);
			log_line(msg);
		}
	}
	return w;
}
