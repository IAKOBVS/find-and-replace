/* SPDX-License-Identifier: MIT */

#ifndef FAR_PIPELINE_SPSC_CASE_H
#define FAR_PIPELINE_SPSC_CASE_H

#include "integration_case.h"
#include "../../include/spsc.h"
#include "../../include/thread_compat.h"

#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define N_ITEMS 200000
#define N_BURST 8

#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			fprintf(stderr, "FAIL: %s\n", msg);                    \
			++integration_failures;                                \
		}                                                              \
	} while (0)

typedef struct {
	spsc_chan_ty *ch;
	size_t n;
	int rc;
} send_ctx_ty;

typedef struct {
	spsc_chan_ty *ch;
	size_t n;
	int rc;
} recv_ctx_ty;

static far_thread_ret_ty
send_many(void *arg)
{
	send_ctx_ty *ctx = (send_ctx_ty *)(void *)arg;
	ctx->rc = 0;
	for (size_t i = 0; i < ctx->n; ++i) {
		if (spsc_chan_send(ctx->ch, (void *)(uintptr_t)(i + 1)) != 0) {
			ctx->rc = -1;
			break;
		}
	}
	return FAR_THREAD_RETURN;
}

static far_thread_ret_ty
recv_many(void *arg)
{
	recv_ctx_ty *ctx = (recv_ctx_ty *)(void *)arg;
	ctx->rc = 0;
	for (size_t i = 0; i < ctx->n; ++i) {
		void *v = spsc_chan_recv(ctx->ch);
		if (v == NULL) {
			ctx->rc = -1;
			break;
		}
		if ((uintptr_t)v != i + 1) {
			ctx->rc = -2;
			break;
		}
	}
	return FAR_THREAD_RETURN;
}

static far_thread_ret_ty
send_until_closed(void *arg)
{
	send_ctx_ty *ctx = (send_ctx_ty *)(void *)arg;
	ctx->rc = 0;
	for (size_t i = 0;; ++i) {
		if (spsc_chan_send(ctx->ch, (void *)(uintptr_t)(i + 1)) != 0) {
			ctx->rc = -1;
			break;
		}
	}
	return FAR_THREAD_RETURN;
}

static far_thread_ret_ty
recv_until_closed(void *arg)
{
	recv_ctx_ty *ctx = (recv_ctx_ty *)(void *)arg;
	ctx->rc = 0;
	if (spsc_chan_recv(ctx->ch) != NULL)
		ctx->rc = 1;
	else
		ctx->rc = -1;
	return FAR_THREAD_RETURN;
}

#endif
