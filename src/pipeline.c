/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2023-2026 James Tirta Halim <tirtajames45 at gmail dot com> */

#include "pipeline.h"
#include "traverse.h"
#include "process.h"
#include "ui.h"
#include "terminal.h"
#include "grep_worker.h"
#include "spmc.h"
#include "spsc.h"
#include "thread_compat.h"
#include "far_assert.h"

#include <errno.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

typedef enum {
	PIPE_STOPPED,
	PIPE_STARTING,
	PIPE_RUNNING,
	PIPE_STOPPING
} pipeline_lifecycle_ty;

pipeline_state_ty P;
static _Atomic(root_ctx_ty *) current_root;
static atomic_ulong root_epoch;
static atomic_ulong root_gen;
static atomic_int pipe_life;

static alignas(64) b_worker_ty static_workers[PIPELINE_STATIC_WORKERS];
static alignas(64) far_thread_ty static_process_threads[PIPELINE_STATIC_WORKERS];
static alignas(64) far_thread_ty static_grep_threads[PIPELINE_STATIC_WORKERS];
static alignas(64) spmc_slot_ty static_work_slots[PIPELINE_DEPTH];

/**
 * @anchor spec_pipeline_set_workers
 * @brief Set the requested B worker count before startup.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param count parameter defined by the owning module contract.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
void
pipeline_set_workers(size_t count)
{
	if (atomic_load_explicit(&pipe_life, memory_order_acquire) != PIPE_STOPPED)
		return;
	if (count == 0)
		count = 1;
	P.requested_workers = count;
}

/**
 * @anchor spec_pipeline_root_set
 * @brief Publish the current root and increment its epoch.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param root per-root pipeline context.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
void
pipeline_root_set(root_ctx_ty *root)
{
	atomic_store_explicit(&current_root, root, memory_order_release);
	atomic_fetch_add_explicit(&root_epoch, 1, memory_order_acq_rel);
}

/**
 * @anchor spec_pipeline_root_get
 * @brief Return the currently published root.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
root_ctx_ty *
pipeline_root_get(void)
{
	return atomic_load_explicit(&current_root, memory_order_acquire);
}

/**
 * @anchor spec_pipeline_root_epoch
 * @brief Return the current root epoch.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Computed count, width, or 1-based position; `0` when no value is available.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
unsigned long
pipeline_root_epoch(void)
{
	return atomic_load_explicit(&root_epoch, memory_order_acquire);
}

/**
 * @anchor spec_pipeline_stopping
 * @brief Report whether worker shutdown was requested.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Nonzero when the condition holds; zero otherwise.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
int
pipeline_stopping(void)
{
	return atomic_load_explicit(&pipe_life, memory_order_acquire) == PIPE_STOPPING;
}

/**
 * @anchor spec_free_state
 * @brief Release pipeline-owned dynamic arrays.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static void
free_state(void)
{
	if (P.workers != NULL) {
		for (size_t i = 0; i < P.worker_count; ++i) {
			far_grep_msg_ty *msg;
			void *node;
			far_result_ty *res;
			while ((msg = pipeline_grep_msg_return_try_recv(i)) != NULL)
				free(msg);
			while ((node = pipeline_retire_node_return_try_recv(i)) != NULL)
				free(node);
			while ((res = pipeline_result_return_try_recv(i)) != NULL)
				free(res);
			grep_cfg_ty *cfg;
			while ((cfg = pipeline_grep_cfg_try_recv(i)) != NULL) {
				free(cfg->find);
				free(cfg->files);
				free(cfg->include);
				free(cfg->exclude);
				free(cfg);
			}
		}
	}
	if (P.workers_heap_owned) {
		free(P.workers);
		free(P.process_threads);
		free(P.grep_threads);
		free(P.work_slots);
	}
	P.workers = NULL;
	P.process_threads = NULL;
	P.grep_threads = NULL;
	P.work_slots = NULL;
	P.worker_count = 0;
	P.grep_count = 0;
	FAR_ASSERT(P.workers == NULL);
}

/**
 * @anchor spec_stop_grep
 * @brief Stop and join the started Stage D workers.
 *
 * @param count Number of D workers already started.
 * @par Threading and Reentrancy:
 *   Called by main during startup rollback and shutdown.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static void
stop_grep(size_t count)
{
	FAR_ASSERT(count <= P.worker_count);
	FAR_ASSERT(count == 0 || (P.workers != NULL && P.grep_threads != NULL));
	for (size_t i = 0; i < count; ++i) {
		(void)spsc_chan_close(&P.workers[i].grep_msg);
		grep_cfg_ty *const stop_msg = (grep_cfg_ty *)calloc(1, sizeof *stop_msg);
		if (jstr_unlikely(stop_msg == NULL))
			jstr_errdie("%s", "Out of memory.\n");
		stop_msg->kind = GREP_CFG_STOP;
		if (pipeline_grep_cfg_send(i, stop_msg) != 0)
			free(stop_msg);
		FAR_THREAD_JOIN(P.grep_threads[i]);
		far_grep_msg_ty *msg;
		while ((msg = pipeline_grep_msg_try_recv(i)) != NULL) {
			for (size_t k = 0; k < msg->count; ++k)
				free(msg->lines[k].owner);
			free(msg);
		}
	}
}

/**
 * @anchor spec_stop_ui_and_grep
 * @brief Stop and join C and D during startup rollback.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static void
stop_ui_and_grep(void)
{
	FAR_ASSERT(P.workers != NULL);
	FAR_ASSERT(P.grep_count <= P.worker_count);
	far_ui_cmd_ty stop;
	stop.kind = FAR_UI_STOP;
	stop.root = NULL;
	(void)spsc_chan_send(&P.ui_cmd, &stop);
	FAR_THREAD_JOIN(P.ui_thread);
	stop_grep(P.grep_count);
}

/**
 * @anchor spec_pipeline_start
 * @brief Initialize queues and start all stage threads once.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
int
pipeline_start(void)
{
	if (atomic_load_explicit(&pipe_life, memory_order_acquire) != PIPE_STOPPED)
		return 0;
	FAR_ASSERT(atomic_load_explicit(&pipe_life, memory_order_relaxed) == PIPE_STOPPED);
	atomic_store_explicit(&pipe_life, PIPE_STARTING, memory_order_release);
	if (P.requested_workers == 0)
		P.requested_workers = default_workers();
	if (P.requested_workers == 0)
		P.requested_workers = 1;
	if (P.requested_workers > (size_t)-1 / sizeof(b_worker_ty)) {
		atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
		return -1;
	}
	P.worker_count = P.requested_workers;
	atomic_init(&current_root, NULL);
	atomic_init(&root_epoch, 0);
	atomic_init(&root_gen, 0);
	P.ui_ack_seq = 0;
	P.grep_count = P.worker_count;
	if (P.worker_count <= PIPELINE_STATIC_WORKERS) {
		P.workers = static_workers;
		P.process_threads = static_process_threads;
		P.grep_threads = static_grep_threads;
		P.work_slots = static_work_slots;
		P.workers_heap_owned = 0;
	} else {
		P.workers = (b_worker_ty *)calloc(P.worker_count, sizeof *P.workers);
		P.process_threads = (far_thread_ty *)calloc(P.worker_count, sizeof *P.process_threads);
		P.grep_threads = (far_thread_ty *)calloc(P.worker_count, sizeof *P.grep_threads);
		P.work_slots = (spmc_slot_ty *)calloc(PIPELINE_DEPTH, sizeof *P.work_slots);
		P.workers_heap_owned = 1;
		if (jstr_unlikely(!P.workers || !P.process_threads || !P.grep_threads || !P.work_slots)) {
			free_state();
			atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
			return -1;
		}
	}
	if (jstr_unlikely(spsc_chan_init(&P.cmd, P.cmd_slots, PIPELINE_CMD_DEPTH) != 0 ||
	                 spmc_chan_init(&P.work, P.work_slots, PIPELINE_DEPTH) != 0 ||
	                 spsc_chan_init(&P.ui_cmd, P.ui_cmd_slots, PIPELINE_UI_DEPTH) != 0 ||
	                 spsc_chan_init(&P.ui_ack, P.ui_ack_slots, PIPELINE_UI_DEPTH) != 0)) {
		free_state();
		atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
		return -1;
	}
	for (size_t i = 0; i < P.worker_count; ++i) {
		atomic_init(&P.workers[i].eos_epoch, 0);
		atomic_init(&P.workers[i].exited_epoch, 0);
		if (jstr_unlikely(spsc_chan_init(&P.workers[i].done, P.workers[i].done_slots, PIPELINE_DONE_DEPTH) != 0 ||
		                 spsc_chan_init(&P.workers[i].grep_work, P.workers[i].grep_work_slots, PIPELINE_GREP_WORK_DEPTH) != 0 ||
		                 spsc_chan_init(&P.workers[i].res_return, P.workers[i].res_return_slots, PIPELINE_RESULT_RETURN_DEPTH) != 0 ||
		                 spsc_chan_init(&P.workers[i].grep_cfg, P.workers[i].grep_cfg_slots, PIPELINE_UI_DEPTH) != 0 ||
		                 spsc_chan_init(&P.workers[i].grep_msg, P.workers[i].grep_msg_slots, PIPELINE_GREP_MSG_DEPTH) != 0 ||
		                 spsc_chan_init(&P.workers[i].grep_msg_return, P.workers[i].grep_msg_return_slots, PIPELINE_GREP_MSG_RETURN_DEPTH) != 0 ||
		                 spsc_chan_init(&P.workers[i].grep_retire, P.workers[i].grep_retire_slots, PIPELINE_GREP_RETIRE_DEPTH) != 0 ||
		                 spsc_chan_init(&P.workers[i].retire_node_return, P.workers[i].retire_node_return_slots, PIPELINE_RETIRE_NODE_RETURN_DEPTH) != 0)) {
			free_state();
			atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
			return -1;
		}
	}
	size_t grep_started = 0;
	for (; grep_started < P.grep_count; ++grep_started) {
		if (jstr_unlikely(FAR_THREAD_CREATE(&P.grep_threads[grep_started], grep_worker_thread, (void *)(uintptr_t)grep_started) != FAR_THREAD_SUCCESS))
			break;
	}
	if (grep_started != P.grep_count) {
		stop_grep(grep_started);
		free_state();
		atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
		return -1;
	}
	if (jstr_unlikely(FAR_THREAD_CREATE(&P.ui_thread, terminal_ui_thread, NULL) != FAR_THREAD_SUCCESS)) {
		stop_grep(P.grep_count);
		free_state();
		atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
		return -1;
	}
	size_t started = 0;
	for (; started < P.worker_count; ++started) {
		if (jstr_unlikely(FAR_THREAD_CREATE(&P.process_threads[started], process_thread, (void *)(uintptr_t)started) != FAR_THREAD_SUCCESS))
			break;
	}
	if (started != P.worker_count) {
		atomic_store_explicit(&pipe_life, PIPE_STOPPING, memory_order_release);
		pipeline_root_set(NULL);
		spmc_chan_close(&P.work);
		for (size_t i = 0; i < started; ++i)
			FAR_THREAD_JOIN(P.process_threads[i]);
		stop_ui_and_grep();
		free_state();
		atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
		return -1;
	}
	if (jstr_unlikely(FAR_THREAD_CREATE(&P.traversal_thread, traverse_thread, NULL) != FAR_THREAD_SUCCESS)) {
		atomic_store_explicit(&pipe_life, PIPE_STOPPING, memory_order_release);
		pipeline_root_set(NULL);
		spmc_chan_close(&P.work);
		for (size_t i = 0; i < P.worker_count; ++i)
			FAR_THREAD_JOIN(P.process_threads[i]);
		stop_ui_and_grep();
		free_state();
		atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
		return -1;
	}
	FAR_ASSERT(atomic_load_explicit(&pipe_life, memory_order_relaxed) == PIPE_STARTING);
	atomic_store_explicit(&pipe_life, PIPE_RUNNING, memory_order_release);
	FAR_ASSERT(P.grep_count == P.worker_count);
	FAR_ASSERT(P.workers != NULL && P.process_threads != NULL);
	FAR_ASSERT(P.grep_threads != NULL && P.work_slots != NULL);
	FAR_ASSERT(atomic_load_explicit(&pipe_life, memory_order_acquire) == PIPE_RUNNING);
	return 0;
}

/**
 * @anchor spec_pipeline_shutdown
 * @brief Stop and join all stage threads and release state.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
void
pipeline_shutdown(void)
{
	if (atomic_load_explicit(&pipe_life, memory_order_acquire) != PIPE_RUNNING)
		return;
	FAR_ASSERT(P.workers != NULL && P.process_threads != NULL);
	FAR_ASSERT(P.grep_threads != NULL);
	FAR_ASSERT(P.grep_count == P.worker_count);
	atomic_store_explicit(&pipe_life, PIPE_STOPPING, memory_order_release);
	(void)spsc_chan_send(&P.cmd, NULL);
	FAR_THREAD_JOIN(P.traversal_thread);
	for (size_t i = 0; i < P.worker_count; ++i)
		FAR_THREAD_JOIN(P.process_threads[i]);
	stop_ui_and_grep();
#if DO_FREE
	free_state();
#endif
	atomic_store_explicit(&pipe_life, PIPE_STOPPED, memory_order_release);
	FAR_ASSERT(atomic_load_explicit(&pipe_life, memory_order_acquire) == PIPE_STOPPED);
}

/**
 * @anchor spec_process_result
 * @brief Apply one Stage-B data result in Stage C.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param res result object produced by Stage B.
 * @param root per-root pipeline context.
 * @param failed parameter defined by the owning module contract.
 * @param canceled parameter defined by the owning module contract.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static void
process_result(far_result_ty *R res, root_ctx_ty *R root, int *R failed, int *R canceled)
{
	FAR_ASSERT(res != NULL);
	FAR_ASSERT(root != NULL);
	if (!*canceled && !res->canceled) {
		if (res->pr.err) {
			if (root->a->confirm_phase == CONFIRM_SCAN) {
				*failed = 1;
				*canceled = 1;
				atomic_store_explicit(&root->cancel, true, memory_order_release);
			} else {
				++root->a->err_count;
			}
		} else if (jstr_chk(ui_result(res, root->a))) {
			if (root->a->confirm_phase == CONFIRM_SCAN) {
				*failed = 1;
				*canceled = 1;
				atomic_store_explicit(&root->cancel, true, memory_order_release);
			} else {
				++root->a->err_count;
			}
		}
	}
	ui_result_free(res);
}

/**
 * @anchor spec_pipeline_run
 * @brief Run one target root through the persistent pipeline.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param root per-root pipeline context.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
int
pipeline_run(root_ctx_ty *R root)
{
	FAR_ASSERT(root != NULL);
	if (jstr_unlikely(atomic_load_explicit(&pipe_life, memory_order_acquire) != PIPE_RUNNING) && pipeline_start() != 0)
		return JSTR_RET_ERR;
	FAR_ASSERT(atomic_load_explicit(&pipe_life, memory_order_acquire) == PIPE_RUNNING);
	atomic_init(&root->cancel, false);
	atomic_init(&root->total, 0);
	atomic_init(&root->jobs_done, 0);
	atomic_init(&root->workers_done, 0);
	atomic_init(&root->eos_taken, false);
	atomic_init(&root->eos_sent, false);
	atomic_init(&root->phase, ROOT_STARTING);
	root->grep_live = (G.mode & MODE_GREP) && G.grep_collect &&
	                  isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
	atomic_init(&root->ftw_ret, JSTR_RET_SUCC);
	atomic_init(&root->prod_errs, 0);
	root->seq = 0;
	if (G.mode & MODE_GREP && G.grep_collect && isatty(STDIN_FILENO) && isatty(STDOUT_FILENO)) {
		far_ui_cmd_ty *const cmd = (far_ui_cmd_ty *)malloc(sizeof *cmd);
		if (jstr_unlikely(!cmd))
			return JSTR_RET_ERR;
		cmd->kind = FAR_UI_ROOT;
		cmd->root = root;
		root->gen = atomic_fetch_add_explicit(&root_gen, 1, memory_order_relaxed) + 1;
		if (jstr_unlikely(spsc_chan_send(&P.ui_cmd, cmd) != 0)) {
			free(cmd);
			return JSTR_RET_ERR;
		}
		if (jstr_unlikely(spsc_chan_send(&P.cmd, root) != 0))
			return JSTR_RET_ERR;
		const int status = pipeline_ui_ack_recv_gen(root->gen);
		if (status < 0)
			return JSTR_RET_ERR;
		if (status != 0)
			return JSTR_RET_ERR;
		const unsigned long ack_epoch = pipeline_root_epoch();
		unsigned int ack_spin = 0;
		for (size_t w = 0; w < P.worker_count; ++w)
			while (atomic_load_explicit(&P.workers[w].exited_epoch, memory_order_acquire) < ack_epoch)
				spsc_backoff(&ack_spin);
		return atomic_load_explicit(&root->ftw_ret, memory_order_acquire);
	}
	if (jstr_unlikely(spsc_chan_send(&P.cmd, root) != 0))
		return JSTR_RET_ERR;
	int failed = 0;
	int canceled = 0;
	int ret = JSTR_RET_SUCC;
	size_t eos = 0;
	size_t data_results = 0;
	unsigned int spin = 0;
	while (eos < 1 || data_results < atomic_load_explicit(&root->total, memory_order_acquire)) {
		int did = 0;
		for (size_t w = 0; w < P.worker_count; ++w) {
			far_result_ty *res;
			while ((res = pipeline_done_try_recv(w)) != NULL) {
				did = 1;
				if (res->kind == FAR_RES_EOS) {
					ui_result_free(res);
					++eos;
					continue;
				}
				++data_results;
				process_result(res, root, &failed, &canceled);
			}
		}
		if (did)
			spin = 0;
		else
			spsc_backoff(&spin);
	}
	const unsigned long epoch = pipeline_root_epoch();
	for (size_t w = 0; w < P.worker_count; ++w)
		while (atomic_load_explicit(&P.workers[w].exited_epoch, memory_order_acquire) < epoch)
			spsc_backoff(&spin);
	FAR_ASSERT(eos >= 1);
	FAR_ASSERT(data_results == atomic_load_explicit(&root->total, memory_order_acquire));
	FAR_ASSERT(atomic_load_explicit(&root->workers_done, memory_order_acquire) >= P.worker_count);
	FAR_ASSERT(atomic_load_explicit(&root->eos_sent, memory_order_acquire));
	/* maybe_send_eos re-stores ROOT_DRAINING from every worker that observes
	 * eos_taken, so a losing worker can downgrade ROOT_EOS after the winner
	 * published it (src/process.c:618 vs :641). Both are valid here. */
	const root_phase_ty phase = atomic_load_explicit(&root->phase, memory_order_acquire);
	FAR_ASSERT(phase == ROOT_EOS || phase == ROOT_DRAINING);
	atomic_store_explicit(&root->phase, ROOT_DONE, memory_order_release);
	root->a->err_count += atomic_load_explicit(&root->prod_errs, memory_order_acquire);
	ret = atomic_load_explicit(&root->ftw_ret, memory_order_acquire);
	if (failed)
		return JSTR_RET_ERR;
	return ret;
}
