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

#include <darlingserver/rpc-ring-lane.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/monitor.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/thread.hpp>

#include <cerrno>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <system_error>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

namespace DarlingServer {

RpcRingLane::RpcRingLane(const std::shared_ptr<Thread>& thread, pid_t peer, uint32_t version):
	_thread(thread),
	_peer(peer),
	_version(version)
{
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) < 0) {
		throw std::system_error(errno, std::generic_category());
	}
	FD server(pair[0]);
	_client = FD(pair[1]);

	int enable = 1;
	if (setsockopt(server.fd(), SOL_SOCKET, SO_PASSCRED, &enable, sizeof(enable)) < 0) {
		throw std::system_error(errno, std::generic_category());
	}
	_socket = std::make_shared<FD>(std::move(server));

	int memory = dserver_rpc_ring_create(&_pair);
	if (memory < 0) {
		throw std::system_error(-memory, std::generic_category());
	}
	_memory = FD(memory);
}

RpcRingLane::~RpcRingLane() {
	shutDown();
	munmap(_pair, sizeof(*_pair));
}

void RpcRingLane::attach(Message& reply) {
	const dserver_rpc_ring_offer accepted{DSERVER_RPC_RING_MAGIC, _version};
	const auto size = reply.data().size();
	reply.data().resize(size + sizeof(accepted));
	memcpy(reply.data().data() + size, &accepted, sizeof(accepted));
	reply.pushDescriptor(_memory.fd());
	_memory.extract();
	reply.pushDescriptor(_client.fd());
	_client.extract();

	std::weak_ptr<RpcRingLane> lane = shared_from_this();
	Server::sharedInstance().addMonitor(std::make_shared<Monitor>(
		_socket, Monitor::Event::Readable | Monitor::Event::HangUp, false, false,
		[lane](const std::shared_ptr<Monitor>& monitor, Monitor::Event) {
			if (auto self = lane.lock()) {
				self->receive(monitor);
			} else {
				Server::sharedInstance().removeMonitor(monitor);
			}
		}));
}

void RpcRingLane::shutDown() {
	shutdown(_socket->fd(), SHUT_RDWR);
	if (_version == DSERVER_RPC_RING_FUTEX_VERSION) {
		syscall(SYS_futex, &_pair->completion, FUTEX_WAKE, 1, nullptr, nullptr, 0);
	}
}

// The doorbell is a capability handed to a registered thread. Check Linux
// credentials on each wake so an inherited or forwarded fd cannot drive it.
static bool validDoorbell(int socket, pid_t peer) {
	static const uid_t serverUid = getuid();
	uint8_t wake;
	struct iovec iov{&wake, sizeof(wake)};
	alignas(struct cmsghdr) char control[CMSG_SPACE(sizeof(struct ucred))];
	struct msghdr message{};
	message.msg_iov = &iov;
	message.msg_iovlen = 1;
	message.msg_control = control;
	message.msg_controllen = sizeof(control);

	ssize_t size;
	do {
		size = recvmsg(socket, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
	} while (size < 0 && errno == EINTR);
	if (size < 0) {
		return false;
	}

	bool matches = false;
	for (auto* cmsg = CMSG_FIRSTHDR(&message); cmsg; cmsg = CMSG_NXTHDR(&message, cmsg)) {
		if (cmsg->cmsg_level != SOL_SOCKET) {
			continue;
		}
		if (cmsg->cmsg_type == SCM_CREDENTIALS && cmsg->cmsg_len == CMSG_LEN(sizeof(struct ucred))) {
			struct ucred credentials;
			memcpy(&credentials, CMSG_DATA(cmsg), sizeof(credentials));
			matches = credentials.pid == peer && credentials.uid == serverUid;
		} else if (cmsg->cmsg_type == SCM_RIGHTS && cmsg->cmsg_len >= CMSG_LEN(0)) {
			// Even a truncated ancillary message may have delivered some descriptors.
			for (size_t offset = 0; offset + sizeof(int) <= cmsg->cmsg_len - CMSG_LEN(0); offset += sizeof(int)) {
				int fd;
				memcpy(&fd, CMSG_DATA(cmsg) + offset, sizeof(fd));
				close(fd);
			}
			return false;
		}
	}
	return size == sizeof(wake) && wake == DSERVER_RPC_RING_WAKE && matches &&
		!(message.msg_flags & (MSG_TRUNC | MSG_CTRUNC));
}

void RpcRingLane::receive(const std::shared_ptr<Monitor>& monitor) {
	auto thread = _thread.lock();
	if (thread && !thread->isDead() && validDoorbell(_socket->fd(), _peer) &&
		!_inFlight.exchange(true, std::memory_order_acq_rel)) {
		dserver_rpc_callhdr_t header{};
		uint32_t length;
		if (dserver_rpc_ring_pop(&_pair->requests, &_requests, &header, sizeof(header), &length) == DSERVER_RPC_RING_OK &&
			length == sizeof(header)) {
			try {
				if (Call::submitRingRequest(thread, shared_from_this(), header)) {
					return;
				}
			} catch (const std::exception&) {
				// Closing the lane releases a caller waiting for a terminal reply.
			}
		}
	}

	shutDown();
	Server::sharedInstance().removeMonitor(monitor);
	if (thread) {
		thread->dropRpcRingLane(this);
	}
}

void RpcRingLane::publish(Message&& reply) {
	if (dserver_rpc_ring_push(&_pair->replies, &_replies, reply.data().data(), reply.data().size()) != DSERVER_RPC_RING_OK) {
		shutDown();
		return;
	}

	// The next request can arrive as soon as the peer receives this wake.
	_inFlight.store(false, std::memory_order_release);
	if (!dserver_rpc_ring_complete(_pair)) {
		return;
	}
	if (_version == DSERVER_RPC_RING_FUTEX_VERSION) {
		syscall(SYS_futex, &_pair->completion, FUTEX_WAKE, 1, nullptr, nullptr, 0);
		return;
	}
	const uint8_t wake = DSERVER_RPC_RING_WAKE;
	ssize_t size;
	do {
		size = send(_socket->fd(), &wake, sizeof(wake), MSG_NOSIGNAL | MSG_DONTWAIT);
	} while (size < 0 && errno == EINTR);
	if (size != sizeof(wake)) {
		shutDown();
	}
}

}
