/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2023-2026 James Tirta Halim <tirtajames45 at gmail dot com> */

#ifndef SPSC_H
#define SPSC_H

#include "far_assert.h"

#include <sched.h>
#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <time.h>

#define SPSC_YIELD_SPIN 64
#define SPSC_SLEEP_NS   100000

typedef struct spsc_chan_ty {
	void **slots;
	size_t cap;
	size_t mask;
	atomic_bool closed;
	int owned;
	alignas(64) atomic_size_t head;
	size_t ctail;
	alignas(64) atomic_size_t tail;
	size_t phead;
#if defined(ENABLE_ASSERTS)
	atomic_flag producer_busy;
#endif
} spsc_chan_ty;

#if defined(ENABLE_ASSERTS)
static inline void
spsc_producer_enter(spsc_chan_ty *c)
{
	FAR_ASSERT(!atomic_flag_test_and_set_explicit(&c->producer_busy, memory_order_acquire));
}

static inline void
spsc_producer_leave(spsc_chan_ty *c)
{
	atomic_flag_clear_explicit(&c->producer_busy, memory_order_release);
}
#else
#define spsc_producer_enter(c) ((void)(c))
#define spsc_producer_leave(c) ((void)(c))
#endif

/**
 * @anchor spec_spsc_backoff
 * @brief Apply bounded exponential backoff for channel waits.
 *
 * @details This function is part of the spsc channel contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param spin parameter defined by the owning module contract.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void
spsc_backoff(unsigned int *spin)
{
	if (*spin >= SPSC_YIELD_SPIN * 4) {
		struct timespec ts;
		ts.tv_sec = 0;
		ts.tv_nsec = SPSC_SLEEP_NS;
		nanosleep(&ts, NULL);
	} else if (*spin >= SPSC_YIELD_SPIN) {
		sched_yield();
	}
	++*spin;
}

/**
 * @anchor spec_spsc_chan_init
 * @brief Initialize a caller-owned bounded SPSC channel.
 *
 * @details This function is part of the spsc channel contract. It reads only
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
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
spsc_chan_init(spsc_chan_ty *c, void **slots, size_t cap)
{
	if (c == NULL || slots == NULL || cap < 2 || (cap & (cap - 1)) != 0)
		return -1;
	c->slots = slots;
	c->cap = cap;
	c->mask = cap - 1;
	c->owned = 0;
	atomic_init(&c->head, 0);
	atomic_init(&c->tail, 0);
	c->ctail = 0;
	c->phead = 0;
	atomic_init(&c->closed, false);
#if defined(ENABLE_ASSERTS)
	atomic_flag_clear(&c->producer_busy);
#endif
	FAR_ASSERT((c->cap & c->mask) == 0);
	FAR_ASSERT(c->mask == c->cap - 1);
	FAR_ASSERT(atomic_load_explicit(&c->head, memory_order_relaxed) == 0);
	FAR_ASSERT(atomic_load_explicit(&c->tail, memory_order_relaxed) == 0);
	FAR_ASSERT(c->ctail == 0 && c->phead == 0);
	return 0;
}

/**
 * @anchor spec_spsc_chan_new
 * @brief Allocate a bounded SPSC channel with caller-independent storage.
 *
 * @details This function is part of the spsc channel contract. It reads only
 *          the inputs named below and writes only the documented outputs.
 *          All pointer inputs must remain valid for the call duration.
 *          Failures never leave a partially published queue item, file, or result.
 * @pre The owning module is initialized and all documented preconditions hold.
 * @param cap power-of-two capacity.
 * @return Pointer to the result object, or `NULL` on failure/end-of-stream.
 * @post On success, all documented outputs, ownership transfers, and counters are updated;
 *       on failure, the caller retains ownership of caller-owned inputs.
 * @par Side Effects:
 *   Only the objects, queues, files, and global state named in the owning contract are modified.
 * @par Threading and Reentrancy:
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline spsc_chan_ty *
spsc_chan_new(size_t cap)
{
	size_t n = 2;
	while (n < cap) {
		if (n > (size_t)-1 / 2)
			return NULL;
		n <<= 1;
	}
	if (n > (size_t)-1 / sizeof(void *))
		return NULL;
	spsc_chan_ty *c = malloc(sizeof *c);
	if (c == NULL)
		return NULL;
	void **slots = calloc(n, sizeof *slots);
	if (slots == NULL)
		goto err;
	if (spsc_chan_init(c, slots, n) != 0)
		goto err;
	c->owned = 1;
	return c;
err:
	free(slots);
	free(c);
	return NULL;
}

/**
 * @anchor spec_spsc_chan_free
 * @brief Release a heap-owned SPSC channel.
 *
 * @details This function is part of the spsc channel contract. It reads only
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
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void
spsc_chan_free(spsc_chan_ty *c)
{
	if (c == NULL)
		return;
	if (c->owned)
		free(c->slots);
	free(c);
}

/**
 * @anchor spec_spsc_chan_send
 * @brief Publish one item to a bounded SPSC channel, blocking while full.
 *
 * @details This function is part of the spsc channel contract. It reads only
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
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
spsc_chan_send(spsc_chan_ty *c, void *v)
{
	unsigned int spin = 0;
	spsc_producer_enter(c);
	const size_t tail = atomic_load_explicit(&c->tail, memory_order_relaxed);
	size_t phead = c->phead;
	FAR_ASSERT(phead <= tail);
	FAR_ASSERT(tail - phead <= c->cap);
	for (;;) {
		if (atomic_load_explicit(&c->closed, memory_order_acquire)) {
			spsc_producer_leave(c);
			return -1;
		}
		if (tail - phead < c->cap) {
			c->slots[tail & c->mask] = v;
			atomic_store_explicit(&c->tail, tail + 1, memory_order_release);
			c->phead = phead;
			spsc_producer_leave(c);
			return 0;
		}
		phead = atomic_load_explicit(&c->head, memory_order_acquire);
		FAR_ASSERT(phead <= tail);
		FAR_ASSERT(tail - phead <= c->cap);
		spsc_backoff(&spin);
	}
}

/**
 * @anchor spec_spsc_chan_try_send
 * @brief Attempt to publish one item without blocking.
 *
 * @details This function is part of the spsc channel contract. It reads only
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
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
spsc_chan_try_send(spsc_chan_ty *c, void *v)
{
	if (atomic_load_explicit(&c->closed, memory_order_acquire))
		return -1;
	spsc_producer_enter(c);
	const size_t tail = atomic_load_explicit(&c->tail, memory_order_relaxed);
	size_t phead = c->phead;
	FAR_ASSERT(phead <= tail);
	FAR_ASSERT(tail - phead <= c->cap);
	if (tail - phead >= c->cap) {
		phead = atomic_load_explicit(&c->head, memory_order_acquire);
		c->phead = phead;
		FAR_ASSERT(phead <= tail);
		if (tail - phead >= c->cap) {
			spsc_producer_leave(c);
			return -1;
		}
	}
	FAR_ASSERT(tail - phead < c->cap);
	c->slots[tail & c->mask] = v;
	atomic_store_explicit(&c->tail, tail + 1, memory_order_release);
	spsc_producer_leave(c);
	return 0;
}

/**
 * @anchor spec_spsc_chan_recv
 * @brief Consume the next item from a bounded SPSC channel.
 *
 * @details This function is part of the spsc channel contract. It reads only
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
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @return The next queued item, or `NULL` once the channel is closed and drained.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void *
spsc_chan_recv(spsc_chan_ty *c)
{
	unsigned int spin = 0;
	const size_t head = atomic_load_explicit(&c->head, memory_order_relaxed);
	size_t ctail = c->ctail;
	FAR_ASSERT(head <= ctail);
	for (;;) {
		if (head == ctail) {
			ctail = atomic_load_explicit(&c->tail, memory_order_acquire);
			FAR_ASSERT(head <= ctail);
			if (head == ctail) {
				if (atomic_load_explicit(&c->closed, memory_order_acquire))
					return NULL;
				spsc_backoff(&spin);
				continue;
			}
		}
		FAR_ASSERT(head < ctail);
		FAR_ASSERT(ctail - head <= c->cap);
		void *v = c->slots[head & c->mask];
		atomic_store_explicit(&c->head, head + 1, memory_order_release);
		c->ctail = ctail;
		return v;
	}
}

/**
 * @anchor spec_spsc_chan_try_recv
 * @brief Attempt to consume the next item without blocking.
 *
 * @details This function is part of the spsc channel contract. It reads only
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
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @return The next queued item, or `NULL` when empty.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void *
spsc_chan_try_recv(spsc_chan_ty *c)
{
	const size_t head = atomic_load_explicit(&c->head, memory_order_relaxed);
	size_t ctail = c->ctail;
	FAR_ASSERT(head <= ctail);
	if (head == ctail) {
		ctail = atomic_load_explicit(&c->tail, memory_order_acquire);
		c->ctail = ctail;
		FAR_ASSERT(head <= ctail);
		if (head == ctail)
			return NULL;
	}
	FAR_ASSERT(head < ctail);
	FAR_ASSERT(ctail - head <= c->cap);
	void *v = c->slots[head & c->mask];
	atomic_store_explicit(&c->head, head + 1, memory_order_release);
	return v;
}

/**
 * @anchor spec_spsc_chan_close
 * @brief Close an SPSC channel and wake blocked peers.
 *
 * @details This function is part of the spsc channel contract. It reads only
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
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline void
spsc_chan_close(spsc_chan_ty *c)
{
	atomic_store_explicit(&c->closed, true, memory_order_release);
}

/**
 * @anchor spec_spsc_chan_is_closed
 * @brief Report whether an SPSC channel is closed.
 *
 * @details This function is part of the spsc channel contract. It reads only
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
 *   Any thread; each channel enforces the single-producer/single-consumer discipline.
 * @note Behavior is defined by current implementation contracts and checked error paths.
 */
static inline int
spsc_chan_is_closed(spsc_chan_ty *c)
{
	return atomic_load_explicit(&c->closed, memory_order_acquire);
}

#endif /* SPSC_H */
