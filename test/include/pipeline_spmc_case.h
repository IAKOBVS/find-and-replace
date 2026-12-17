/* SPDX-License-Identifier: MIT */

#ifndef FAR_PIPELINE_SPMC_CASE_H
#define FAR_PIPELINE_SPMC_CASE_H

#include "integration_case.h"
#include "../../include/spmc.h"
#include "../../include/thread_compat.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define N_CONSUMERS 4
#define N_PER       5000
#define N_ITEMS     (N_CONSUMERS * N_PER)
#define CAP         8

#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			fprintf(stderr, "FAIL: %s\n", msg);                    \
			++integration_failures;                                \
		}                                                              \
	} while (0)

typedef struct {
	spmc_chan_ty *ch;
	atomic_int *seen;
} consume_ctx_ty;

static far_thread_ret_ty
consume(void *arg)
{
	consume_ctx_ty *ctx = (consume_ctx_ty *)(void *)arg;
	for (size_t i = 0; i < N_PER; ++i) {
		void *v = spmc_chan_recv(ctx->ch);
		if (v == NULL)
			return (far_thread_ret_ty)1;
		const size_t idx = (size_t)(uintptr_t)v - 1;
		if (idx >= N_ITEMS)
			return (far_thread_ret_ty)2;
		atomic_fetch_add_explicit(&ctx->seen[idx], 1, memory_order_relaxed);
	}
	return FAR_THREAD_RETURN;
}

typedef struct {
	spmc_chan_ty *ch;
	void *result;
} close_ctx_ty;

static far_thread_ret_ty
recv_one(void *arg)
{
	close_ctx_ty *ctx = (close_ctx_ty *)(void *)arg;
	ctx->result = spmc_chan_recv(ctx->ch);
	return FAR_THREAD_RETURN;
}

#endif
