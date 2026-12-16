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

#pragma once

#include <memory>
#include <atomic>
#include <darlingserver/rpc-ring.h>
#include <darlingserver/utility.hpp>
#include <sys/types.h>

namespace DarlingServer {
	class Message;
	class Monitor;
	class Thread;

	class RpcRingLane : public std::enable_shared_from_this<RpcRingLane> {
	public:
		RpcRingLane(const std::shared_ptr<Thread>& thread, pid_t peer, uint32_t version);
		~RpcRingLane();

		void attach(Message& reply);
		void publish(Message&& reply);
		void shutDown();

	private:
		void receive(const std::shared_ptr<Monitor>& monitor);

		std::weak_ptr<Thread> _thread;
		pid_t _peer;
	uint32_t _version;
		std::shared_ptr<FD> _socket;
		FD _client;
		FD _memory;
		dserver_rpc_ring_pair* _pair = nullptr;
		uint32_t _requests = 0;
		uint32_t _replies = 0;
		std::atomic<bool> _inFlight{false};
	};
}
