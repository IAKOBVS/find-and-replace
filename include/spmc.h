/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2023-2026 James Tirta Halim <tirtajames45 at gmail dot com> */

#ifndef SPMC_H
#define SPMC_H

#include "far_assert.h"
#include "spsc.h"

#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>

typedef struct spmc_slot_ty {
	alignas(64) atomic_size_t seq;
	void *v;
} spmc_slot_ty;

typedef struct spmc_chan_ty {
	spmc_slot_ty *slots;
	size_t cap;
	size_t mask;
	size_t tail;
	atomic_bool closed;
	alignas(64) atomic_size_t head;
} spmc_chan_ty;

/**
 * @anchor spec_spmc_chan_init
 * @brief Initialize a caller-owned bounded SPMC channel.
 *
 * @details This function is part of the spmc channel contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param c input character or channel.
 * @param slots caller-provided backing slot array.
 * @param cap power-of-two capacity.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage A produces; only B workers consume.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
spmc_chan_init(spmc_chan_ty *c, spmc_slot_ty *slots, size_t cap)
{
	if (c == NULL || slots == NULL || cap < 2 || (cap & (cap - 1)) != 0)
		return -1;
	FAR_ASSERT((cap & (cap - 1)) == 0 && cap >= 2);
	c->slots = slots;
	c->cap = cap;
	c->mask = cap - 1;
	c->tail = 0;
	for (size_t i = 0; i < cap; ++i)
		atomic_init(&slots[i].seq, i);
	atomic_init(&c->head, 0);
	atomic_init(&c->closed, false);
	FAR_ASSERT((c->cap & c->mask) == 0);
	FAR_ASSERT(c->tail == 0 && atomic_load_explicit(&c->head, memory_order_relaxed) == 0);
	return 0;
}

/**
 * @anchor spec_spmc_chan_send
 * @brief Publish one item from the single producer to any consumer.
 *
 * @details This function is part of the spmc channel contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param c input character or channel.
 * @param v opaque value published into the queue.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage A produces; only B workers consume.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
spmc_chan_send(spmc_chan_ty *c, void *v)
{
	unsigned int spin = 0;
	for (;;) {
		if (atomic_load_explicit(&c->closed, memory_order_acquire))
			return -1;
		spmc_slot_ty *const slot = &c->slots[c->tail & c->mask];
		FAR_ASSERT((c->tail & c->mask) == (size_t)(slot - c->slots));
		const size_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
		FAR_ASSERT(seq == c->tail ||
		           (c->tail >= c->cap && seq == c->tail - c->cap + 1));
		if (seq == c->tail) {
			slot->v = v;
			atomic_store_explicit(&slot->seq, c->tail + 1, memory_order_release);
			++c->tail;
			return 0;
		}
		spsc_backoff(&spin);
	}
}

/**
 * @anchor spec_spmc_chan_recv
 * @brief Claim the next available item, blocking while empty.
 *
 * @details This function is part of the spmc channel contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param c input character or channel.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage A produces; only B workers consume.
 * @return The next queued item, or `NULL` once the channel is closed and drained.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void *
spmc_chan_recv(spmc_chan_ty *c)
{
	unsigned int spin = 0;
	const size_t pos = atomic_fetch_add_explicit(&c->head, 1, memory_order_acq_rel);
	spmc_slot_ty *const slot = &c->slots[pos & c->mask];
	FAR_ASSERT((pos & c->mask) == (size_t)(slot - c->slots));
	for (;;) {
		const size_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
		if (seq == pos + 1) {
			void *const v = slot->v;
			atomic_store_explicit(&slot->seq, pos + c->cap, memory_order_release);
			return v;
		}
		if (atomic_load_explicit(&c->closed, memory_order_acquire))
			return NULL;
		spsc_backoff(&spin);
	}
}

/**
 * @anchor spec_spmc_chan_try_recv
 * @brief Attempt to claim the next available item without blocking.
 *
 * @details This function is part of the spmc channel contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param c input character or channel.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage A produces; only B workers consume.
 * @return The next queued item, or `NULL` when empty.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void *
spmc_chan_try_recv(spmc_chan_ty *c)
{
	for (;;) {
		const size_t head = atomic_load_explicit(&c->head, memory_order_relaxed);
		spmc_slot_ty *const slot = &c->slots[head & c->mask];
		FAR_ASSERT((head & c->mask) == (size_t)(slot - c->slots));
		const size_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
		if (seq != head + 1)
			return NULL;
		size_t expected = head;
		if (atomic_compare_exchange_weak_explicit(&c->head, &expected, head + 1,
		                                          memory_order_acq_rel, memory_order_relaxed)) {
			FAR_ASSERT(expected == head);
			void *const v = slot->v;
			atomic_store_explicit(&slot->seq, head + c->cap, memory_order_release);
			return v;
		}
	}
}

/**
 * @anchor spec_spmc_chan_close
 * @brief Close an SPMC channel.
 *
 * @details This function is part of the spmc channel contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param c input character or channel.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage A produces; only B workers consume.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void
spmc_chan_close(spmc_chan_ty *c)
{
	atomic_store_explicit(&c->closed, true, memory_order_release);
}

/**
 * @anchor spec_spmc_chan_is_closed
 * @brief Report whether an SPMC channel is closed.
 *
 * @details This function is part of the spmc channel contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param c input character or channel.
 * @return Zero on success; nonzero on failure, except documented predicates.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Stage A produces; only B workers consume.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
spmc_chan_is_closed(spmc_chan_ty *c)
{
	return atomic_load_explicit(&c->closed, memory_order_acquire);
}

#endif /* SPMC_H */
