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

#define _GNU_SOURCE
#include <darlingserver/rpc-ring.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(condition) do { \
	if (!(condition)) { \
		fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
		exit(EXIT_FAILURE); \
	} \
} while (0)

static void test_bounds(void)
{
	struct dserver_rpc_ring ring = {0};
	uint32_t producer = 0, consumer = 0;
	uint32_t payload = 42, result, size;
	CHECK(dserver_rpc_ring_pop(&ring, &consumer, &result, sizeof(result), &size) == DSERVER_RPC_RING_WOULD_BLOCK);
	for (unsigned i = 0; i < DSERVER_RPC_RING_SLOTS; ++i) {
		CHECK(dserver_rpc_ring_push(&ring, &producer, &payload, sizeof(payload)) == DSERVER_RPC_RING_OK);
	}
	CHECK(dserver_rpc_ring_push(&ring, &producer, &payload, sizeof(payload)) == DSERVER_RPC_RING_WOULD_BLOCK);
	CHECK(dserver_rpc_ring_push(&ring, &producer, &payload, DSERVER_RPC_RING_BYTES + 1) == DSERVER_RPC_RING_INVALID);
	CHECK(dserver_rpc_ring_pop(&ring, &consumer, &result, sizeof(result) - 1, &size) == DSERVER_RPC_RING_INVALID);
	CHECK(consumer == 0);
	CHECK(dserver_rpc_ring_pop(&ring, &consumer, &result, sizeof(result), &size) == DSERVER_RPC_RING_OK);
	CHECK(result == payload && size == sizeof(payload));

	ring.slots[1].size = DSERVER_RPC_RING_BYTES + 1;
	CHECK(dserver_rpc_ring_pop(&ring, &consumer, &result, sizeof(result), &size) == DSERVER_RPC_RING_INVALID);
	CHECK(consumer == 1);

	ring.published = consumer + DSERVER_RPC_RING_SLOTS + 1;
	CHECK(dserver_rpc_ring_pop(&ring, &consumer, &result, sizeof(result), &size) == DSERVER_RPC_RING_INVALID);
	ring.released = producer + 1;
	CHECK(dserver_rpc_ring_push(&ring, &producer, &payload, sizeof(payload)) == DSERVER_RPC_RING_INVALID);
}

static void test_cross_process(void)
{
	struct dserver_rpc_ring_pair* pair;
	int fd = dserver_rpc_ring_create(&pair);
	CHECK(fd >= 0);
	CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	CHECK(ftruncate(fd, 0) == -1);
	CHECK(ftruncate(fd, sizeof(*pair) * 2) == -1);
	struct dserver_rpc_ring* ring = &pair->requests;

	// Cross the wire counter wrap within the first few transfers.
	uint32_t cursor = UINT32_MAX - 3;
	ring->published = ring->released = cursor;
	pid_t child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		struct dserver_rpc_ring_pair* client = mmap(NULL, sizeof(*client),
			PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		CHECK(client != MAP_FAILED && client != pair);
		CHECK(munmap(pair, sizeof(*pair)) == 0);
		CHECK(close(fd) == 0);
		ring = &client->requests;
		for (uint32_t i = 0; i < 100000; ++i) {
			uint8_t payload[DSERVER_RPC_RING_BYTES];
			uint32_t length = 1 + i % sizeof(payload);
			for (uint32_t j = 0; j < length; ++j) {
				payload[j] = (uint8_t)(i + 37 * j);
			}
			enum dserver_rpc_ring_result state;
			while ((state = dserver_rpc_ring_push(ring, &cursor, payload, length)) == DSERVER_RPC_RING_WOULD_BLOCK) {
				sched_yield();
			}
			CHECK(state == DSERVER_RPC_RING_OK);
		}
		_exit(0);
	}

	CHECK(close(fd) == 0);
	for (uint32_t i = 0; i < 100000; ++i) {
		uint8_t payload[DSERVER_RPC_RING_BYTES];
		uint32_t length;
		enum dserver_rpc_ring_result state;
		while ((state = dserver_rpc_ring_pop(ring, &cursor, payload, sizeof(payload), &length)) == DSERVER_RPC_RING_WOULD_BLOCK) {
			sched_yield();
		}
		CHECK(state == DSERVER_RPC_RING_OK && length == 1 + i % sizeof(payload));
		for (uint32_t j = 0; j < length; ++j) {
			CHECK(payload[j] == (uint8_t)(i + 37 * j));
		}
	}

	int status;
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(munmap(pair, sizeof(*pair)) == 0);
}

static void test_completion(void)
{
	struct dserver_rpc_ring_pair pair = {0};

	// If the server publishes first, the client can consume the reply directly.
	CHECK(!dserver_rpc_ring_complete(&pair));
	CHECK(!dserver_rpc_ring_arm_wait(&pair));
	CHECK(pair.completion == DSERVER_RPC_RING_READY);

	// If the client parks first, the server must wake it exactly once.
	pair.completion = DSERVER_RPC_RING_RUNNING;
	CHECK(dserver_rpc_ring_arm_wait(&pair));
	CHECK(dserver_rpc_ring_complete(&pair));
	CHECK(pair.completion == DSERVER_RPC_RING_READY);
}

int main(void)
{
	test_bounds();
	test_cross_process();
	test_completion();
	return 0;
}
