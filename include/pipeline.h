/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2023-2026 James Tirta Halim <tirtajames45 at gmail dot com> */

#ifndef PIPELINE_H
#define PIPELINE_H

#include "stage.h"
#include "spsc.h"
#include "spmc.h"
#include "thread_compat.h"
#include "far_assert.h"

#include <errno.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

#define PIPELINE_DEPTH 256
#define PIPELINE_STATIC_WORKERS 8
#define PIPELINE_DONE_DEPTH 128
#define PIPELINE_CMD_DEPTH 16
#define PIPELINE_UI_DEPTH 16
#define PIPELINE_GREP_WORK_DEPTH 64
#define PIPELINE_GREP_MSG_DEPTH 64
#define PIPELINE_GREP_MSG_RETURN_DEPTH 64
#define PIPELINE_GREP_RETIRE_DEPTH 8
#define PIPELINE_RETIRE_NODE_RETURN_DEPTH 8
#define PIPELINE_RESULT_RETURN_DEPTH 128

typedef struct b_worker_ty {
	alignas(64) spsc_chan_ty done;
	alignas(64) void *done_slots[PIPELINE_DONE_DEPTH];
	alignas(64) spsc_chan_ty grep_work;
	alignas(64) void *grep_work_slots[PIPELINE_GREP_WORK_DEPTH];
	alignas(64) spsc_chan_ty res_return;
	alignas(64) void *res_return_slots[PIPELINE_RESULT_RETURN_DEPTH];
	alignas(64) atomic_ulong eos_epoch;
	alignas(64) atomic_ulong exited_epoch;
	alignas(64) spsc_chan_ty grep_cfg;
	alignas(64) void *grep_cfg_slots[PIPELINE_UI_DEPTH];
	alignas(64) spsc_chan_ty grep_msg;
	alignas(64) void *grep_msg_slots[PIPELINE_GREP_MSG_DEPTH];
	alignas(64) spsc_chan_ty grep_msg_return;
	alignas(64) void *grep_msg_return_slots[PIPELINE_GREP_MSG_RETURN_DEPTH];
	alignas(64) spsc_chan_ty grep_retire;
	alignas(64) void *grep_retire_slots[PIPELINE_GREP_RETIRE_DEPTH];
	alignas(64) spsc_chan_ty retire_node_return;
	alignas(64) void *retire_node_return_slots[PIPELINE_RETIRE_NODE_RETURN_DEPTH];
} b_worker_ty;

typedef struct pipeline_state_ty {
	alignas(64) spsc_chan_ty cmd;
	alignas(64) void *cmd_slots[PIPELINE_CMD_DEPTH];
	alignas(64) spmc_chan_ty work;
	spmc_slot_ty *work_slots;
	alignas(64) spsc_chan_ty ui_cmd;
	alignas(64) void *ui_cmd_slots[PIPELINE_UI_DEPTH];
	alignas(64) spsc_chan_ty ui_ack;
	alignas(64) void *ui_ack_slots[PIPELINE_UI_DEPTH];
	alignas(64) far_ui_ack_ty ui_ack_ring[PIPELINE_UI_DEPTH];
	unsigned long ui_ack_seq;
	b_worker_ty *workers;
	far_thread_ty *process_threads;
	far_thread_ty *grep_threads;
	size_t worker_count;
	size_t grep_count;
	size_t requested_workers;
	int workers_heap_owned;
	far_thread_ty traversal_thread;
	far_thread_ty ui_thread;
} pipeline_state_ty;

extern pipeline_state_ty P;

/**
 * @anchor spec_parse_env_workers
 * @brief Parse the FAR_THREADS environment value.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param s input string.
 * @return Computed count, width, or 1-based position; `0` when no value is available.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline size_t
parse_env_workers(const char *s)
{
	if (s == NULL || *s == '\0')
		return 0;
	char *end;
	errno = 0;
	const unsigned long v = strtoul(s, &end, 10);
	if (errno != 0 || *end != '\0' || v == 0)
		return 0;
	return (size_t)v;
}

/**
 * @anchor spec_default_workers
 * @brief Compute the default B worker count.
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
static inline size_t
default_workers(void)
{
	const size_t env = parse_env_workers(getenv("FAR_THREADS"));
	if (env != 0)
		return env;
	long n = sysconf(_SC_NPROCESSORS_ONLN);
	if (n < 1)
		n = 1;
	return (size_t)n;
}

/**
 * @brief Set the requested B worker count before startup.
 *
 * @details Contract for the public declaration in pipeline.h. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          Pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param count parameter defined by the owning contract.
 * @post On success, documented outputs, ownership transfers, and counters are updated;
 *       on failure, caller-owned inputs remain valid.
 * @par Side Effects:
 *   Only objects, queues, files, and global state named by the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage or main as documented in docs/ARCHITECTURE.md.
 */
void pipeline_set_workers(size_t count);
/**
 * @anchor spec_pipeline_worker_count
 * @brief Return the active or requested B worker count.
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
static inline size_t
pipeline_worker_count(void)
{
	if (P.worker_count != 0) {
		FAR_ASSERT(P.worker_count >= 1);
		return P.worker_count;
	}
	if (P.requested_workers != 0)
		return P.requested_workers;
	return default_workers();
}
/**
 * @anchor spec_pipeline_uses_static_workers
 * @brief Report whether the active or last-started pipeline uses static worker storage.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Nonzero when the active or last-started B worker and work-slot arrays are static;
 *         zero when they were heap-allocated. Before any start, the default static
 *         choice is reported.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_uses_static_workers(void)
{
	return !P.workers_heap_owned;
}
/**
 * @brief Publish the current root and increment its epoch.
 *
 * @details Contract for the public declaration in pipeline.h. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          Pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param root per-root pipeline context.
 * @post On success, documented outputs, ownership transfers, and counters are updated;
 *       on failure, caller-owned inputs remain valid.
 * @par Side Effects:
 *   Only objects, queues, files, and global state named by the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage or main as documented in docs/ARCHITECTURE.md.
 */
void pipeline_root_set(root_ctx_ty *root);
/**
 * @brief Return the currently published root.
 *
 * @details Contract for the public declaration in pipeline.h. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          Pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @post On success, documented outputs, ownership transfers, and counters are updated;
 *       on failure, caller-owned inputs remain valid.
 * @par Side Effects:
 *   Only objects, queues, files, and global state named by the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage or main as documented in docs/ARCHITECTURE.md.
 */
root_ctx_ty *pipeline_root_get(void);
/**
 * @brief Return the current root epoch.
 *
 * @details Contract for the public declaration in pipeline.h. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          Pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Computed count, width, or 1-based position; `0` when no value is available.
 * @post On success, documented outputs, ownership transfers, and counters are updated;
 *       on failure, caller-owned inputs remain valid.
 * @par Side Effects:
 *   Only objects, queues, files, and global state named by the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage or main as documented in docs/ARCHITECTURE.md.
 */
unsigned long pipeline_root_epoch(void);
/**
 * @anchor spec_pipeline_worker_eos_mark
 * @brief Claim this worker's EOS slot for one root epoch.
 *
 * @details Atomically stores EPOCH if it is newer than the worker's last EOS
 *          epoch. Exactly one caller per worker/root epoch receives success.
 * @param worker Owning B worker index.
 * @param epoch Current root epoch.
 * @return Nonzero when this caller owns the EOS; zero when already claimed.
 * @par Threading and Reentrancy:
 *   Called by Stage B workers; one atomic per worker.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_worker_eos_mark(size_t worker, unsigned long epoch)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return 0;
	unsigned long last = atomic_load_explicit(&P.workers[worker].eos_epoch, memory_order_relaxed);
	while (last < epoch) {
		if (atomic_compare_exchange_weak_explicit(&P.workers[worker].eos_epoch,
		                                          &last, epoch,
		                                          memory_order_acq_rel,
		                                          memory_order_relaxed)) {
			FAR_ASSERT(last < epoch);
			return 1;
		}
	}
	return 0;
}
/**
 * @brief Report whether worker shutdown was requested.
 *
 * @details Contract for the public declaration in pipeline.h. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          Pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Nonzero when the condition holds; zero otherwise.
 * @post On success, documented outputs, ownership transfers, and counters are updated;
 *       on failure, caller-owned inputs remain valid.
 * @par Side Effects:
 *   Only objects, queues, files, and global state named by the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage or main as documented in docs/ARCHITECTURE.md.
 */
int pipeline_stopping(void);
/**
 * @brief Initialize queues and start all stage threads once.
 *
 * @details Contract for the public declaration in pipeline.h. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          Pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, documented outputs, ownership transfers, and counters are updated;
 *       on failure, caller-owned inputs remain valid.
 * @par Side Effects:
 *   Only objects, queues, files, and global state named by the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage or main as documented in docs/ARCHITECTURE.md.
 */
int pipeline_start(void);
/**
 * @brief Stop and join all stage threads and release state.
 *
 * @details Contract for the public declaration in pipeline.h. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          Pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @post On success, documented outputs, ownership transfers, and counters are updated;
 *       on failure, caller-owned inputs remain valid.
 * @par Side Effects:
 *   Only objects, queues, files, and global state named by the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage or main as documented in docs/ARCHITECTURE.md.
 */
void pipeline_shutdown(void);
/**
 * @brief Run one target root through the persistent pipeline.
 *
 * @details Contract for the public declaration in pipeline.h. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          Pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param root per-root pipeline context.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, documented outputs, ownership transfers, and counters are updated;
 *       on failure, caller-owned inputs remain valid.
 * @par Side Effects:
 *   Only objects, queues, files, and global state named by the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage or main as documented in docs/ARCHITECTURE.md.
 */
int pipeline_run(root_ctx_ty *R root);

/**
 * @anchor spec_pipeline_cmd_recv
 * @brief Receive the next root command from main.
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
static inline root_ctx_ty *
pipeline_cmd_recv(void)
{
	return (root_ctx_ty *)spsc_chan_recv(&P.cmd);
}
/**
 * @anchor spec_pipeline_work_send
 * @brief Publish one work job into the shared SPMC queue.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param job owned work item.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_work_send(far_job_ty *job)
{
	return spmc_chan_send(&P.work, job);
}
/**
 * @anchor spec_pipeline_work_try_recv
 * @brief Attempt to claim one work job.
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
static inline far_job_ty *
pipeline_work_try_recv(void)
{
	return (far_job_ty *)spmc_chan_try_recv(&P.work);
}
/**
 * @anchor spec_pipeline_done_send
 * @brief Publish one result to the caller’s private C queue.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param worker zero-based B worker index.
 * @param res result object produced by Stage B.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_done_send(size_t worker, far_result_ty *res)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return -1;
	return spsc_chan_send(&P.workers[worker].done, res);
}
/**
 * @anchor spec_pipeline_done_try_recv
 * @brief Attempt to consume a result from one worker queue.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param worker zero-based B worker index.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline far_result_ty *
pipeline_done_try_recv(size_t worker)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return NULL;
	return (far_result_ty *)spsc_chan_try_recv(&P.workers[worker].done);
}
/**
 * @anchor spec_pipeline_grep_work_send
 * @brief Publish one raw result to the caller’s D queue.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param worker zero-based B worker index.
 * @param res result object produced by Stage B.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_grep_work_send(size_t worker, far_result_ty *res)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return -1;
	return spsc_chan_send(&P.workers[worker].grep_work, res);
}
/**
 * @anchor spec_pipeline_grep_work_try_recv
 * @brief Attempt to consume a raw result from one D queue.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param worker zero-based B worker index.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline far_result_ty *
pipeline_grep_work_try_recv(size_t worker)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return NULL;
	return (far_result_ty *)spsc_chan_try_recv(&P.workers[worker].grep_work);
}
/**
 * @anchor spec_pipeline_grep_msg_send
 * @brief Publish one D match batch to C.
 *
 * @param worker Owning Stage D worker index.
 * @param msg owned message object.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @par Threading and Reentrancy:
 *   Called by Stage D; consumed by Stage C.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_grep_msg_send(size_t worker, far_grep_msg_ty *msg)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return -1;
	return spsc_chan_send(&P.workers[worker].grep_msg, msg);
}
/**
 * @anchor spec_pipeline_grep_msg_recv
 * @brief Block on the next D match message from one worker.
 *
 * @param worker Owning Stage D worker index.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @par Threading and Reentrancy:
 *   Called only by Stage C.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline far_grep_msg_ty *
pipeline_grep_msg_recv(size_t worker)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return NULL;
	return (far_grep_msg_ty *)spsc_chan_recv(&P.workers[worker].grep_msg);
}
/**
 * @anchor spec_pipeline_grep_msg_try_recv
 * @brief Attempt to consume a D match message from one worker.
 *
 * @param worker Owning Stage D worker index.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @par Threading and Reentrancy:
 *   Called only by Stage C.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline far_grep_msg_ty *
pipeline_grep_msg_try_recv(size_t worker)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return NULL;
	return (far_grep_msg_ty *)spsc_chan_try_recv(&P.workers[worker].grep_msg);
}
/**
 * @anchor spec_pipeline_grep_cfg_send
 * @brief Publish a grep configuration snapshot to one D worker.
 *
 * @param worker Owning Stage D worker index.
 * @param cfg configuration snapshot.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @par Threading and Reentrancy:
 *   Called by Stage C; consumed by Stage D.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_grep_cfg_send(size_t worker, grep_cfg_ty *cfg)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return -1;
	return spsc_chan_send(&P.workers[worker].grep_cfg, cfg);
}
/**
 * @anchor spec_pipeline_grep_cfg_recv
 * @brief Block on the next grep configuration snapshot for one D worker.
 *
 * @param worker Owning Stage D worker index.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @par Threading and Reentrancy:
 *   Called only by Stage D.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline grep_cfg_ty *
pipeline_grep_cfg_recv(size_t worker)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return NULL;
	return (grep_cfg_ty *)spsc_chan_recv(&P.workers[worker].grep_cfg);
}
/**
 * @anchor spec_pipeline_grep_cfg_try_recv
 * @brief Attempt to consume a grep configuration snapshot for one D worker.
 *
 * @param worker Owning Stage D worker index.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @par Threading and Reentrancy:
 *   Called only by Stage D.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline grep_cfg_ty *
pipeline_grep_cfg_try_recv(size_t worker)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return NULL;
	return (grep_cfg_ty *)spsc_chan_try_recv(&P.workers[worker].grep_cfg);
}
/**
 * @anchor spec_pipeline_grep_retire_try_send
 * @brief Attempt to hand a retired match list to one D worker.
 *
 * @param worker Owning Stage D worker index.
 * @param lines match list to modify or retire.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @par Threading and Reentrancy:
 *   Called by Stage C; consumed by Stage D.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_grep_retire_try_send(size_t worker, grep_lines_ty *lines)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return -1;
	return spsc_chan_try_send(&P.workers[worker].grep_retire, lines);
}
/**
 * @anchor spec_pipeline_grep_retire_try_recv
 * @brief Attempt to consume a retired match list in one D worker.
 *
 * @param worker Owning Stage D worker index.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @par Threading and Reentrancy:
 *   Called only by Stage D.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @par Side Effects:
 *   May read/write caller-provided buffers, global module state, or perform I/O as required by implementation.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline grep_lines_ty *
pipeline_grep_retire_try_recv(size_t worker)
{
	if (jstr_unlikely(worker >= P.worker_count))
		return NULL;
	return (grep_lines_ty *)spsc_chan_try_recv(&P.workers[worker].grep_retire);
}
/**
 * @anchor spec_pipeline_ui_cmd_recv
 * @brief Block on the next UI command.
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
static inline far_ui_cmd_ty *
pipeline_ui_cmd_recv(void)
{
	return (far_ui_cmd_ty *)spsc_chan_recv(&P.ui_cmd);
}
/**
 * @anchor spec_pipeline_ui_cmd_try_recv
 * @brief Attempt to consume a UI command.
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
static inline far_ui_cmd_ty *
pipeline_ui_cmd_try_recv(void)
{
	return (far_ui_cmd_ty *)spsc_chan_try_recv(&P.ui_cmd);
}
/**
 * @anchor spec_pipeline_ui_ack_send
 * @brief Acknowledge a UI root or END command.
 *
 * @details This function is part of the pipeline.c contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param gen root generation that produced the acknowledgement.
 * @param status acknowledgement status.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Named stage/main as documented in ARCHITECTURE.md.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_ui_ack_send(unsigned long gen, int status)
{
	far_ui_ack_ty *const ack = &P.ui_ack_ring[P.ui_ack_seq % PIPELINE_UI_DEPTH];
	++P.ui_ack_seq;
	ack->gen = gen;
	ack->status = status;
	return spsc_chan_send(&P.ui_ack, ack);
}
/**
 * @anchor spec_pipeline_ui_ack_recv
 * @brief Wait for a UI acknowledgement.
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
static inline int
pipeline_ui_ack_recv(void)
{
	far_ui_ack_ty *const ack = (far_ui_ack_ty *)spsc_chan_recv(&P.ui_ack);
	if (ack == NULL)
		return -1;
	return ack->status;
}
/**
 * @anchor spec_pipeline_ui_ack_recv_gen
 * @brief Wait for the acknowledgement of one root generation.
 *
 * @details Discards acknowledgements tagged with another generation so a
 *          stale ack can never retire a root that is still running.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param gen root generation to match.
 * @return The acknowledgement status, or -1 when the channel is closed.
 * @post On success, the matching acknowledgement is consumed;
 *       on failure, no acknowledgement is consumed.
 * @par Side Effects:
 *   None beyond consuming one or more queued acknowledgements.
 * @par Threading and Reentrancy:
 *   Main thread only.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_ui_ack_recv_gen(unsigned long gen)
{
	for (;;) {
		far_ui_ack_ty *const ack = (far_ui_ack_ty *)spsc_chan_recv(&P.ui_ack);
		if (ack == NULL)
			return -1;
		if (ack->gen == gen)
			return ack->status;
	}
}
/**
 * @anchor spec_pipeline_ui_finish
 * @brief  Request END and wait for acknowledgement.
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
static inline int
pipeline_ui_finish(void)
{
	static const far_ui_cmd_ty cmd = { .kind = FAR_UI_END, .root = NULL };
	if (jstr_unlikely(spsc_chan_send(&P.ui_cmd, (void *)&cmd) != 0))
		return -1;
	return pipeline_ui_ack_recv();
}
/**
 * @anchor spec_pipeline_result_return_try_send
 * @brief Return a processed result object to its owning B worker.
 * @details Non-blocking SPSC handoff. On success ownership transfers to the
 *          worker; on failure the caller keeps ownership.
 * @pre WORKER is a valid active worker index and RES is a finished result.
 * @param worker Owning B worker index.
 * @param res Result object to recycle.
 * @return Zero on successful handoff; nonzero when the queue is full/invalid.
 * @post On success RES must not be accessed by the caller.
 * @par Side Effects:
 *   Publishes one pointer into the worker return queue.
 * @par Threading and Reentrancy:
 *   Called by Stage C or D; one producer per queue.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_result_return_try_send(size_t worker, far_result_ty *res)
{
	if (worker >= P.worker_count || res == NULL)
		return -1;
	return spsc_chan_try_send(&P.workers[worker].res_return, res);
}
/**
 * @anchor spec_pipeline_result_return_try_recv
 * @brief Try to reclaim a recycled result object for one B worker.
 * @details Non-blocking SPSC receive. Caller owns the returned object.
 * @pre WORKER is a valid active worker index.
 * @param worker Owning B worker index.
 * @return Recycled result object, or NULL if none is available.
 * @post Caller must clear the object before reuse.
 * @par Side Effects:
 *   Consumes one pointer from the worker return queue.
 * @par Threading and Reentrancy:
 *   Called only by the owning Stage B worker.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline far_result_ty *
pipeline_result_return_try_recv(size_t worker)
{
	if (worker >= P.worker_count)
		return NULL;
	return (far_result_ty *)spsc_chan_try_recv(&P.workers[worker].res_return);
}

/**
 * @anchor spec_pipeline_grep_msg_return_try_send
 * @brief Return a consumed grep message to the producer.
 * @details Non-blocking SPSC handoff. On success ownership transfers to Stage D.
 * @pre MSG is a fully processed grep message.
 * @param worker Owning Stage D worker index.
 * @param msg Message object to recycle.
 * @return Zero on successful handoff; nonzero if the queue is full/invalid.
 * @post On success the caller must not access MSG.
 * @par Side Effects:
 *   Publishes one pointer into the worker's grep-message return queue.
 * @par Threading and Reentrancy:
 *   Called by Stage C; consumed by Stage D.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_grep_msg_return_try_send(size_t worker, far_grep_msg_ty *msg)
{
	if (worker >= P.worker_count || msg == NULL)
		return -1;
	return spsc_chan_try_send(&P.workers[worker].grep_msg_return, msg);
}
/**
 * @anchor spec_pipeline_grep_msg_return_try_recv
 * @brief Try to reclaim a recycled grep message.
 * @details Non-blocking SPSC receive. Caller owns the returned object.
 * @param worker Owning Stage D worker index.
 * @return Recycled message object, or NULL if none is available.
 * @post Caller must clear the object before reuse.
 * @par Side Effects:
 *   Consumes one pointer from the worker's grep-message return queue.
 * @par Threading and Reentrancy:
 *   Called only by Stage D.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline far_grep_msg_ty *
pipeline_grep_msg_return_try_recv(size_t worker)
{
	if (worker >= P.worker_count)
		return NULL;
	return (far_grep_msg_ty *)spsc_chan_try_recv(&P.workers[worker].grep_msg_return);
}

/**
 * @anchor spec_pipeline_retire_node_return_try_send
 * @brief Return a retire node to Stage C for reuse.
 * @param worker Owning Stage D worker index.
 * @param node Retire node pointer.
 * @return Zero on successful handoff; nonzero if the queue is full/invalid.
 * @par Side Effects:
 *   Publishes one pointer into the worker's retire-node return queue.
 * @par Threading and Reentrancy:
 *   Called by Stage D; consumed by Stage C.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
pipeline_retire_node_return_try_send(size_t worker, void *node)
{
	if (worker >= P.worker_count || node == NULL)
		return -1;
	return spsc_chan_try_send(&P.workers[worker].retire_node_return, node);
}
/**
 * @anchor spec_pipeline_retire_node_return_try_recv
 * @brief Try to reclaim a returned retire node.
 * @param worker Owning Stage D worker index.
 * @return Retire node pointer, or NULL if none is available.
 * @par Side Effects:
 *   Consumes one pointer from the worker's retire-node return queue.
 * @par Threading and Reentrancy:
 *   Called only by Stage C.
 * @pre Caller provides valid pointers, initialized state, and lengths within object bounds.
 * @post On success updates outputs/state as specified; on failure returns an error/empty result without corrupting unrelated state.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void *
pipeline_retire_node_return_try_recv(size_t worker)
{
	if (worker >= P.worker_count)
		return NULL;
	return spsc_chan_try_recv(&P.workers[worker].retire_node_return);
}

#endif /* PIPELINE_H */
