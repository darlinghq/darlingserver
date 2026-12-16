/*
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef DARLINGSERVER_RPC_RING_H
#define DARLINGSERVER_RPC_RING_H

#include <stdint.h>
#include <string.h>

// Single-producer, single-consumer transport for small socket RPC payloads.
// One ring per direction. Each endpoint keeps its own cursor in private memory.
// The shared region must be zeroed before either endpoint is allowed to use it.
enum {
	DSERVER_RPC_RING_SLOTS = 8,
	DSERVER_RPC_RING_WORDS = 32,
	DSERVER_RPC_RING_BYTES = DSERVER_RPC_RING_WORDS * sizeof(uint32_t),
};

// A client appends this record to a normal host_self_trap call to offer
// the transport. Old servers read the normal request prefix and reply with
// the normal port name. An accepting server appends the same record to the
// normal reply and sends the memfd and the doorbell socket, in that order.
#define DSERVER_RPC_RING_MAGIC UINT32_C(0x474e5244)
#define DSERVER_RPC_RING_VERSION UINT32_C(1)
#define DSERVER_RPC_RING_FUTEX_VERSION UINT32_C(2)
#define DSERVER_RPC_RING_WAKE UINT8_C(1)

struct dserver_rpc_ring_offer {
	uint32_t magic;
	uint32_t version;
};

struct dserver_rpc_ring_slot {
	uint32_t size;
	uint32_t words[DSERVER_RPC_RING_WORDS];
};

struct dserver_rpc_ring {
	uint32_t published;
	uint32_t published_padding[15];
	uint32_t released;
	uint32_t released_padding[15];
	struct dserver_rpc_ring_slot slots[DSERVER_RPC_RING_SLOTS];
};

enum dserver_rpc_ring_completion {
	DSERVER_RPC_RING_RUNNING,
	DSERVER_RPC_RING_WAITING,
	DSERVER_RPC_RING_READY,
};

struct dserver_rpc_ring_pair {
	uint32_t completion;
	uint32_t completion_padding[15];
	struct dserver_rpc_ring requests;
	struct dserver_rpc_ring replies;
};

// Reset only after collecting the previous completion. The exchange publishes
// the reply and tells the server whether the client armed the wait.
static inline int dserver_rpc_ring_complete(struct dserver_rpc_ring_pair* pair)
{
	return __atomic_exchange_n(&pair->completion, DSERVER_RPC_RING_READY, __ATOMIC_ACQ_REL) == DSERVER_RPC_RING_WAITING;
}

// Return true once the client is committed to reading a wake. If the exchange
// loses to the server's publication, no wake is owed and the reply is ready.
static inline int dserver_rpc_ring_arm_wait(struct dserver_rpc_ring_pair* pair)
{
	uint32_t expected = DSERVER_RPC_RING_RUNNING;
	return __atomic_compare_exchange_n(&pair->completion, &expected, DSERVER_RPC_RING_WAITING,
		0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

#ifdef __cplusplus
extern "C" {
#endif

// Server-side allocation. Returns an owned CLOEXEC fd or a negative Linux
// errno. On success the caller owns the mapping and may close the fd after
// passing it to the client. The size is sealed before the fd can be sent.
int dserver_rpc_ring_create(struct dserver_rpc_ring_pair** out);

#ifdef __cplusplus
}
#endif

enum dserver_rpc_ring_result {
	DSERVER_RPC_RING_OK,
	DSERVER_RPC_RING_WOULD_BLOCK,
	DSERVER_RPC_RING_INVALID,
};

#if defined(__cplusplus)
static_assert(sizeof(dserver_rpc_ring) == 1184, "RPC ring wire layout");
static_assert(__atomic_always_lock_free(sizeof(uint32_t), 0), "shared counters must be lock-free");
#else
_Static_assert(sizeof(struct dserver_rpc_ring) == 1184, "RPC ring wire layout");
_Static_assert(__atomic_always_lock_free(sizeof(uint32_t), 0), "shared counters must be lock-free");
#endif

static inline enum dserver_rpc_ring_result dserver_rpc_ring_push(
	struct dserver_rpc_ring* ring, uint32_t* cursor, const void* data, uint32_t size)
{
	if (size > DSERVER_RPC_RING_BYTES) {
		return DSERVER_RPC_RING_INVALID;
	}

	uint32_t used = *cursor - __atomic_load_n(&ring->released, __ATOMIC_ACQUIRE);
	if (used >= DSERVER_RPC_RING_SLOTS) {
		return used == DSERVER_RPC_RING_SLOTS ? DSERVER_RPC_RING_WOULD_BLOCK : DSERVER_RPC_RING_INVALID;
	}

	struct dserver_rpc_ring_slot* slot = &ring->slots[*cursor % DSERVER_RPC_RING_SLOTS];
	uint32_t words[DSERVER_RPC_RING_WORDS] = {0};
	if (size) {
		memcpy(words, data, size);
	}
	uint32_t count = (size + sizeof(uint32_t) - 1) / sizeof(uint32_t);
	for (uint32_t i = 0; i < count; ++i) {
		__atomic_store_n(&slot->words[i], words[i], __ATOMIC_RELAXED);
	}
	__atomic_store_n(&slot->size, size, __ATOMIC_RELAXED);
	__atomic_store_n(&ring->published, ++*cursor, __ATOMIC_RELEASE);
	return DSERVER_RPC_RING_OK;
}

static inline enum dserver_rpc_ring_result dserver_rpc_ring_pop(
	struct dserver_rpc_ring* ring, uint32_t* cursor, void* data, uint32_t capacity, uint32_t* size)
{
	uint32_t available = __atomic_load_n(&ring->published, __ATOMIC_ACQUIRE) - *cursor;
	if (!available) {
		return DSERVER_RPC_RING_WOULD_BLOCK;
	}
	if (available > DSERVER_RPC_RING_SLOTS) {
		return DSERVER_RPC_RING_INVALID;
	}

	const struct dserver_rpc_ring_slot* slot = &ring->slots[*cursor % DSERVER_RPC_RING_SLOTS];
	uint32_t length = __atomic_load_n(&slot->size, __ATOMIC_RELAXED);
	if (length > DSERVER_RPC_RING_BYTES || length > capacity) {
		return DSERVER_RPC_RING_INVALID;
	}

	// Copy once into private memory. A peer can still rewrite its words
	// while we read, so dispatch must validate this copy as untrusted input.
	uint32_t words[DSERVER_RPC_RING_WORDS];
	uint32_t count = (length + sizeof(uint32_t) - 1) / sizeof(uint32_t);
	for (uint32_t i = 0; i < count; ++i) {
		words[i] = __atomic_load_n(&slot->words[i], __ATOMIC_RELAXED);
	}
	if (length) {
		memcpy(data, words, length);
	}
	*size = length;
	__atomic_store_n(&ring->released, ++*cursor, __ATOMIC_RELEASE);
	return DSERVER_RPC_RING_OK;
}

#endif
