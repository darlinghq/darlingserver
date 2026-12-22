/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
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

#ifndef _DARLINGSERVER_MESSAGE_HPP_
#define _DARLINGSERVER_MESSAGE_HPP_

#include <sys/socket.h>
#include <sys/un.h>
#include <vector>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <functional>
#include <array>

namespace DarlingServer {
	class Address {
	private:
		struct sockaddr_un _address;
		size_t _size;

	public:
		Address();
		Address(const struct sockaddr_un& rawAddress, size_t addressSize = sizeof(struct sockaddr_un));

		struct sockaddr_un& raw();
		const struct sockaddr_un& raw() const;

		// an all-zero `sun_path`: sending to it fails, so the send path drops the address (see `MessageQueue::sendMany`)
		bool isEmpty() const;

		size_t rawSize() const;
		void setRawSize(size_t newRawSize);
	};

	/**
	 * A C++ wrapper for local (Unix) SOCK_DGRAM/SOCK_SEQPACKET socket messages, with support for file descriptors (SCM_RIGHTS) and credentials (SCM_CREDENTIALS).
	 */
	class Message {
	private:
		struct msghdr _header;
		struct iovec _dataDescriptor;
		std::vector<uint8_t> _buffer;
		struct cmsghdr* _controlHeader = nullptr;
		Address _socketAddress;
		std::function<void()> _sendNotificationCallback = nullptr;
		std::function<void(int)> _sendFailureCallback = nullptr;

		void _initWithOther(Message&&);
		void _cleanupSelf();

		struct cmsghdr* _credentialsHeader();
		const struct cmsghdr* _credentialsHeader() const;
		struct cmsghdr* _descriptorHeader();
		const struct cmsghdr* _descriptorHeader() const;
		size_t _descriptorSpace() const;

		void _ensureCredentialsHeader();
		void _ensureDescriptorHeader(size_t descriptorSpace);

	public:
		/**
		 * Default-initializes a Message.
		 *
		 * By default, the data buffer holds 256 bytes and the control data buffer has space for 4 descriptors.
		 *
		 * If this Message is being used to receive a message from a socket, you must preallocate
		 * the buffers for the recvmsg/recvmmsg call. The buffers are already preallocated to the
		 * sizes specified by in this constructor, however, if you wish to grow the data buffer,
		 * you can call pushData() with a null buffer pointer and a non-zero size. If you wish to
		 * grow the control data buffer, you can call pushDescriptor() with a descriptor value of `-1`.
		 */
		Message(size_t bufferSpace = 256, size_t descriptorSpace = 4, std::function<void()> sendNotificationCallback = nullptr);
		~Message();

		/**
		 * Caches this process's PID, UID and GID for the credentials attached to every Message,
		 * instead of querying them for each one.
		 *
		 * Call this once, before any other thread is started and after the final change of
		 * the process's IDs. Without it, every Message queries them itself. A forked child
		 * discards the cache.
		 */
		static void initializeServerCredentials();

		Message(Message&&);
		Message& operator=(Message&&);

		Message(const Message&) = delete;
		Message& operator=(const Message&) = delete;

		struct msghdr& rawHeader();
		const struct msghdr& rawHeader() const;

		std::vector<uint8_t>& data();
		const std::vector<uint8_t>& data() const;

		// a reference: the send path checks `isEmpty()` on it for every message it sends
		const Address& address() const;
		void setAddress(Address address);

		bool copyCredentialsOut(struct ucred& outputCredentials) const;
		void copyCredentialsIn(const struct ucred& inputCredentials);

		pid_t pid() const;
		void setPID(pid_t pid);

		uid_t uid() const;
		void setUID(uid_t uid);

		gid_t gid() const;
		void setGID(gid_t gid);

		std::function<void()> sendNotificationCallback() const;
		void setSendNotificationCallback(std::function<void()> sendNotificationCallback);

		/**
		 * Called with an errno value when the message is dropped instead of sent.
		 */
		std::function<void(int)> sendFailureCallback() const;
		void setSendFailureCallback(std::function<void(int)> sendFailureCallback);

		/**
		 * Returns an array of all the descritors currently owned by this Message.
		 *
		 * Note that the descriptors are still owned by this Message during and after this call.
		 * Callers should NOT close the descriptors they receive in the returned vector.
		 *
		 * See extractDescriptor() for a method that will transfer ownership of a descriptor to the caller.
		 */
		std::vector<int> descriptors() const;

		/**
		 * Acquires ownership of the given descriptor.
		 *
		 * Note that callers should NOT close the descriptor after a call to this method.
		 * This Message becomes the owner of the descriptor and will take care of closing it.
		 */
		void pushDescriptor(int descriptor);

		/**
		 * Extracts a single descriptor from this Message, transferring ownership of it to the caller.
		 *
		 * @returns The descriptor that was extracted, or `-1` if it was not found.
		 */
		int extractDescriptor(int descriptor);

		/**
		 * Like extractDescriptor(), but extracts it based on its index in the vector returned by descriptors().
		 */
		int extractDescriptorAtIndex(size_t index);

		/**
		 * Transfers the descriptor at an original SCM_RIGHTS slot. Earlier
		 * extractions leave empty slots and do not change the remaining indices.
		 */
		int extractDescriptorAtSlot(size_t slot);

		/**
		 * Gives up ownership of the descriptors previously held by this Message and acquires ownership
		 * of the descriptors passed in the given vector.
		 *
		 * Note that this method does not return the old descriptors in any way,
		 * so if the caller wishes to know what they were, they must call descriptors() before calling this method.
		 */
		void replaceDescriptors(const std::vector<int>& newDescriptors);
	};

	/**
	 * A thread-safe Message queue with methods for sending and receiving messages.
	 */
	class MessageQueue {
	private:
		std::deque<Message> _messages;

		// the last sendMany() stopped with messages left because the kernel was out of memory (ENOBUFS, ENOMEM)
		bool _outOfMemory = false;
		// receiveMany()'s receive buffers; a slot is refilled only after its message was taken,
		// so a round that receives little does not allocate a whole new set of buffers
		std::array<std::optional<Message>, 16> _receiveSlots;
		mutable std::mutex _lock;
		std::function<void()> _messageArrivalNotificationCallback = nullptr;

		void _notifyIfNotEmpty();

	public:
		void setMessageArrivalNotificationCallback(std::function<void()> messageArrivalNotificationCallback);

		void push(Message&& message);

		/**
		 * Queues the message and sends as much of the queue as the socket takes right away, on the calling thread.
		 *
		 * Sending always starts at the head of the queue (as in sendMany()), so the message never overtakes messages
		 * queued before it. The message-arrival notification callback is only called when messages are left in the queue,
		 * i.e. when the socket could not take them all or sending failed; whoever handles it retries with sendMany().
		 * Errors are thrown as in sendMany(), after that notification; the messages stay queued.
		 */
		void pushAndSend(Message&& message, int socket);

		std::optional<Message> pop();

		/**
		 * Sends queued messages from the head until the queue is empty or the socket refuses one. Returns false when it
		 * stopped with messages left. After EAGAIN the owner waits for the socket to become writable; after ENOBUFS or
		 * ENOMEM it must retry on a timer (retryTimeoutMs()).
		 */
		bool sendMany(int socket);

		/**
		 * Messages dropped for good since the server started (process-wide, across all queues), for the state dump.
		 */
		static uint64_t outgoingDropCount();
		static uint64_t incomingDropCount();

		/**
		 * How soon the owner of the queue has to call sendMany() again, as an epoll_wait() timeout: a few milliseconds
		 * when the last sendMany() stopped on ENOBUFS or ENOMEM, otherwise -1 (no limit).
		 *
		 * Those errors are not tied to anything that later makes the socket writable again, so no EPOLLOUT edge is promised.
		 * Every client waits for its reply with no time limit, so one reply left in the queue for ever stalls all of them.
		 */
		int retryTimeoutMs() const;
		bool receiveMany(int socket);

		bool empty() const;
	};
};

#endif // _DARLINGSERVER_MESSAGE_HPP_
