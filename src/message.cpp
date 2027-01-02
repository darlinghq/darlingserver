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

#include <darlingserver/message.hpp>
#include <darlingserver/logging.hpp>
#include <unistd.h>
#include <cstdlib>
#include <stdexcept>
#include <new>
#include <mutex>
#include <atomic>
#include <system_error>
#include <darlingserver/logging.hpp>
#include <cstring>
#include <optional>
#include <pthread.h>

static DarlingServer::Log messageLog("message");

// set by Message::initializeServerCredentials(); written once before any other thread exists
static std::optional<struct ucred> cachedCredentials;

static struct ucred outgoingCredentials() {
	if (cachedCredentials) {
		return *cachedCredentials;
	}

	struct ucred creds;
	creds.pid = getpid();
	creds.uid = getuid();
	creds.gid = getgid();
	return creds;
};

void DarlingServer::Message::initializeServerCredentials() {
	if (cachedCredentials) {
		throw std::logic_error("Server credentials already initialized");
	}

	// a forked child has a different PID and must not send the parent's
	int result = pthread_atfork(nullptr, nullptr, []() {
		cachedCredentials.reset();
	});
	if (result != 0) {
		throw std::system_error(result, std::generic_category(), "Failed to register fork handler for the server credentials");
	}

	cachedCredentials = outgoingCredentials();
};

DarlingServer::Address::Address() {
	_address.sun_family = AF_UNIX;
	memset(_address.sun_path, 0, sizeof(_address.sun_path));
	_size = sizeof(_address);
};

DarlingServer::Address::Address(const struct sockaddr_un& rawAddress, size_t addressLength) {
	_address = rawAddress;
	_size = addressLength;
};

struct sockaddr_un& DarlingServer::Address::raw() {
	return _address;
};

const struct sockaddr_un& DarlingServer::Address::raw() const {
	return _address;
};

bool DarlingServer::Address::isEmpty() const {
	for (size_t i = 0; i < sizeof(_address.sun_path); ++i) {
		if (_address.sun_path[i] != '\0') {
			return false;
		}
	}
	return true;
};

size_t DarlingServer::Address::rawSize() const {
	return _size;
};

void DarlingServer::Address::setRawSize(size_t newRawSize) {
	_size = newRawSize;
};

DarlingServer::Message::Message(size_t bufferSpace, size_t descriptorSpace, std::function<void()> sendNotificationCallback):
	_sendNotificationCallback(sendNotificationCallback)
{
	// allocate the data buffer first: if that throws, the destructor does not run and would not free the control buffer
	_buffer.resize(bufferSpace);

	size_t controlLen = CMSG_SPACE(sizeof(struct ucred)) + (descriptorSpace > 0 ? CMSG_SPACE(sizeof(int) * descriptorSpace) : 0);
	_controlHeader = static_cast<decltype(_controlHeader)>(malloc(controlLen));

	if (!_controlHeader) {
		throw std::bad_alloc();
	}

	_controlHeader->cmsg_len = CMSG_LEN(sizeof(struct ucred));
	_controlHeader->cmsg_level = SOL_SOCKET;
	_controlHeader->cmsg_type = SCM_CREDENTIALS;
	struct ucred ourCreds = outgoingCredentials();
	// the cmsg man page says memcpy should be used with CMSG_DATA instead of direct pointer access
	memcpy(CMSG_DATA(_controlHeader), &ourCreds, sizeof(ourCreds));

	if (descriptorSpace > 0) {
		auto fdHeader = reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(_controlHeader) + CMSG_SPACE(sizeof(struct ucred)));
		fdHeader->cmsg_len = CMSG_LEN(sizeof(int) * descriptorSpace);
		fdHeader->cmsg_level = SOL_SOCKET;
		fdHeader->cmsg_type = SCM_RIGHTS;
		for (size_t i = 0; i < descriptorSpace; ++i) {
			const int fd = -1;
			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &fd, sizeof(int));
		}
	}

	_header.msg_name = &_socketAddress.raw();
	_header.msg_namelen = _socketAddress.rawSize();
	_header.msg_iov = &_dataDescriptor;
	_header.msg_iovlen = 1;
	_header.msg_control = _controlHeader;
	_header.msg_controllen = controlLen;
	_header.msg_flags = 0;

	_dataDescriptor.iov_base = _buffer.data();
	_dataDescriptor.iov_len = _buffer.size();
};

void DarlingServer::Message::_initWithOther(Message&& other) {
	_sendNotificationCallback = std::move(other._sendNotificationCallback);
	other._sendNotificationCallback = nullptr;
	_sendFailureCallback = std::move(other._sendFailureCallback);
	other._sendFailureCallback = nullptr;

	_buffer = std::move(other._buffer);
	_socketAddress = std::move(other._socketAddress);
	_controlHeader = std::move(other._controlHeader);

	other._controlHeader = nullptr;

	_header = std::move(other._header);
	_header.msg_name = &_socketAddress.raw();
	_header.msg_iov = &_dataDescriptor;

	_dataDescriptor.iov_base = _buffer.data();
	_dataDescriptor.iov_len = _buffer.size();
};

void DarlingServer::Message::_cleanupSelf() {
	if (_controlHeader) {
		auto fdHeader = _descriptorHeader();
		if (fdHeader) {
			for (size_t i = 0; i < _descriptorSpace(); ++i) {
				int fd = -1;
				memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
				if (fd != -1) {
					close(fd);
				}
			}
		}
		free(_controlHeader);
		_controlHeader = nullptr;
	}
};

struct cmsghdr* DarlingServer::Message::_credentialsHeader() {
	return const_cast<struct cmsghdr*>(const_cast<const Message*>(this)->_credentialsHeader());
};

const struct cmsghdr* DarlingServer::Message::_credentialsHeader() const {
	const struct cmsghdr* hdr = CMSG_FIRSTHDR(&_header);

	while (hdr) {
		if (hdr->cmsg_level == SOL_SOCKET && hdr->cmsg_type == SCM_CREDENTIALS) {
			return hdr;
		}

		hdr = CMSG_NXTHDR(const_cast<struct msghdr*>(&_header), const_cast<struct cmsghdr*>(hdr));
	}

	return nullptr;
};

struct cmsghdr* DarlingServer::Message::_descriptorHeader() {
	return const_cast<struct cmsghdr*>(const_cast<const Message*>(this)->_descriptorHeader());
};

const struct cmsghdr* DarlingServer::Message::_descriptorHeader() const {
	const struct cmsghdr* hdr = CMSG_FIRSTHDR(&_header);

	while (hdr) {
		if (hdr->cmsg_level == SOL_SOCKET && hdr->cmsg_type == SCM_RIGHTS) {
			return hdr;
		}

		hdr = CMSG_NXTHDR(const_cast<struct msghdr*>(&_header), const_cast<struct cmsghdr*>(hdr));
	}

	return nullptr;
};

size_t DarlingServer::Message::_descriptorSpace() const {
	auto hdr = _descriptorHeader();

	if (!hdr) {
		return 0;
	}

	return (hdr->cmsg_len - (reinterpret_cast<uintptr_t>(CMSG_DATA(hdr)) - reinterpret_cast<uintptr_t>(hdr))) / sizeof(int);
};

DarlingServer::Message::~Message() {
	_cleanupSelf();
};

DarlingServer::Message::Message(Message&& other) {
	_initWithOther(std::move(other));
};

DarlingServer::Message& DarlingServer::Message::operator=(Message&& other) {
	_cleanupSelf();
	_initWithOther(std::move(other));
	return *this;
};

struct msghdr& DarlingServer::Message::rawHeader() {
	return _header;
};

const struct msghdr& DarlingServer::Message::rawHeader() const {
	return _header;
};

std::vector<uint8_t>& DarlingServer::Message::data() {
	return _buffer;
};

const std::vector<uint8_t>& DarlingServer::Message::data() const {
	return _buffer;
};

const DarlingServer::Address& DarlingServer::Message::address() const {
	return _socketAddress;
};

void DarlingServer::Message::setAddress(Address address) {
	_socketAddress = address;
	_header.msg_namelen = _socketAddress.rawSize();
};

std::vector<int> DarlingServer::Message::descriptors() const {
	std::vector<int> descriptors;
	auto fdHeader = _descriptorHeader();

	if (fdHeader) {
		for (size_t i = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd != -1) {
				descriptors.push_back(fd);
			}
		}
	}

	return descriptors;
};

void DarlingServer::Message::pushDescriptor(int descriptor) {
	if (auto fdHeader = _descriptorHeader()) {
		for (size_t i = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd != -1) {
				continue;
			}

			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &descriptor, sizeof(int));
			return;
		}
	}

	auto oldSpace = _descriptorSpace();
	_ensureDescriptorHeader(oldSpace + 1);
	memcpy(CMSG_DATA(_descriptorHeader()) + (sizeof(int) * oldSpace), &descriptor, sizeof(int));
};

int DarlingServer::Message::extractDescriptor(int descriptor) {
	if (auto fdHeader = _descriptorHeader()) {
		for (size_t i = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd != descriptor) {
				continue;
			}

			fd = -1;
			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &fd, sizeof(int));
			return descriptor;
		}
	}

	return -1;
};

int DarlingServer::Message::extractDescriptorAtIndex(size_t index) {
	if (auto fdHeader = _descriptorHeader()) {
		for (size_t i = 0, presentIndex = 0; i < _descriptorSpace(); ++i) {
			int fd = -1;
			memcpy(&fd, CMSG_DATA(fdHeader) + (sizeof(int) * i), sizeof(int));
			if (fd == -1) {
				continue;
			}

			if (presentIndex++ != index) {
				continue;
			}

			int tmp = -1;
			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &tmp, sizeof(int));
			return fd;
		}
	}

	return -1;
};

int DarlingServer::Message::extractDescriptorAtSlot(size_t slot) {
	auto header = _descriptorHeader();
	if (!header || slot >= _descriptorSpace())
		return -1;
	auto bytes = CMSG_DATA(header) + sizeof(int) * slot;
	int fd;
	memcpy(&fd, bytes, sizeof(fd));
	int empty = -1;
	memcpy(bytes, &empty, sizeof(empty));
	return fd;
}

void DarlingServer::Message::replaceDescriptors(const std::vector<int>& newDescriptors) {
	_ensureDescriptorHeader(newDescriptors.size());
	memcpy(CMSG_DATA(_descriptorHeader()), newDescriptors.data(), sizeof(int) * newDescriptors.size());
};

bool DarlingServer::Message::copyCredentialsOut(struct ucred& outputCredentials) const {
	auto credHeader = _credentialsHeader();

	if (credHeader) {
		memcpy(&outputCredentials, CMSG_DATA(credHeader), sizeof(outputCredentials));
		return true;
	} else {
		return false;
	}
};

void DarlingServer::Message::copyCredentialsIn(const struct ucred& inputCredentials) {
	_ensureCredentialsHeader();
	memcpy(CMSG_DATA(_credentialsHeader()), &inputCredentials, sizeof(inputCredentials));
};

void DarlingServer::Message::_ensureCredentialsHeader() {
	if (_credentialsHeader()) {
		return;
	}

	auto fdHeader = _descriptorHeader();
	auto descSpace = _descriptorSpace();
	size_t controlLen = CMSG_SPACE(sizeof(struct ucred)) + (descSpace > 0 ? CMSG_SPACE(sizeof(int) * descSpace) : 0);
	auto tmp = static_cast<decltype(_controlHeader)>(malloc(controlLen));
	auto old = _controlHeader;
	struct cmsghdr* credHeader = nullptr;

	if (!tmp) {
		throw std::bad_alloc();
	}

	_controlHeader = tmp;
	_header.msg_control = _controlHeader;

	credHeader = _controlHeader;

	if (descSpace > 0) {
		auto newFdHeader = reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(_controlHeader) + CMSG_SPACE(sizeof(struct ucred)));
		memcpy(newFdHeader, fdHeader, CMSG_SPACE(sizeof(int) * descSpace));
	}

	free(old);

	_header.msg_controllen = controlLen;

	credHeader->cmsg_len = CMSG_LEN(sizeof(struct ucred));
	credHeader->cmsg_level = SOL_SOCKET;
	credHeader->cmsg_type = SCM_CREDENTIALS;

	struct ucred creds = outgoingCredentials();
	memcpy(CMSG_DATA(credHeader), &creds, sizeof(struct ucred));
};

void DarlingServer::Message::_ensureDescriptorHeader(size_t newSpace) {
	if (_descriptorSpace() == newSpace) {
		return;
	}

	auto credHeader = _credentialsHeader();
	size_t oldSpace = _descriptorSpace();
	size_t controlLen = (credHeader ? CMSG_SPACE(sizeof(struct ucred)) : 0) + (newSpace == 0 ? 0 : CMSG_SPACE(sizeof(int) * newSpace));

	if (controlLen == 0) {
		free(_controlHeader);
		_controlHeader = nullptr;
		_header.msg_control = nullptr;
		_header.msg_controllen = 0;
		return;
	}

	auto tmp = static_cast<decltype(_controlHeader)>(malloc(controlLen));
	auto old = _controlHeader;
	auto oldFdHeader = _descriptorHeader();
	struct cmsghdr* fdHeader = nullptr;

	if (!tmp) {
		throw std::bad_alloc();
	}

	_controlHeader = tmp;
	_header.msg_control = _controlHeader;

	if (credHeader) {
		memcpy(_controlHeader, credHeader, CMSG_SPACE(sizeof(struct ucred)));
		fdHeader = reinterpret_cast<decltype(_controlHeader)>(reinterpret_cast<char*>(_controlHeader) + CMSG_SPACE(sizeof(struct ucred)));
	} else {
		fdHeader = _controlHeader;
	}

	// the descriptors pushed so far stay (the new header is written over the same layout below)
	if (oldFdHeader && newSpace > 0) {
		memcpy(CMSG_DATA(fdHeader), CMSG_DATA(oldFdHeader), sizeof(int) * (oldSpace < newSpace ? oldSpace : newSpace));
	}

	free(old);

	_header.msg_controllen = controlLen;

	if (newSpace > 0) {
		fdHeader->cmsg_len = CMSG_LEN(sizeof(int) * newSpace);
		fdHeader->cmsg_level = SOL_SOCKET;
		fdHeader->cmsg_type = SCM_RIGHTS;

		for (size_t i = oldSpace; i < newSpace; ++i) {
			int fd = -1;
			memcpy(CMSG_DATA(fdHeader) + (sizeof(int) * i), &fd, sizeof(int));
		}
	}
};

pid_t DarlingServer::Message::pid() const {
	struct ucred creds;

	if (copyCredentialsOut(creds)) {
		return creds.pid;
	} else {
		return -1;
	}
};

void DarlingServer::Message::setPID(pid_t pid) {
	_ensureCredentialsHeader();
	struct ucred creds;
	copyCredentialsOut(creds);
	creds.pid = pid;
	copyCredentialsIn(creds);
};

uid_t DarlingServer::Message::uid() const {
	struct ucred creds;

	if (copyCredentialsOut(creds)) {
		return creds.uid;
	} else {
		return -1;
	}
};

void DarlingServer::Message::setUID(uid_t uid) {
	_ensureCredentialsHeader();
	struct ucred creds;
	copyCredentialsOut(creds);
	creds.uid = uid;
	copyCredentialsIn(creds);
};

gid_t DarlingServer::Message::gid() const {
	struct ucred creds;

	if (copyCredentialsOut(creds)) {
		return creds.gid;
	} else {
		return -1;
	}
};

void DarlingServer::Message::setGID(gid_t gid) {
	_ensureCredentialsHeader();
	struct ucred creds;
	copyCredentialsOut(creds);
	creds.gid = gid;
	copyCredentialsIn(creds);
};

std::function<void()> DarlingServer::Message::sendNotificationCallback() const {
	return _sendNotificationCallback;
};

void DarlingServer::Message::setSendNotificationCallback(std::function<void()> sendNotificationCallback) {
	_sendNotificationCallback = sendNotificationCallback;
};

std::function<void(int)> DarlingServer::Message::sendFailureCallback() const {
	return _sendFailureCallback;
};

void DarlingServer::Message::setSendFailureCallback(std::function<void(int)> sendFailureCallback) {
	_sendFailureCallback = sendFailureCallback;
};

//
// message queue
//

void DarlingServer::MessageQueue::push(Message&& message) {
	std::unique_lock lock(_lock);
	_messages.push_back(std::move(message));

	if (_messages.size() > 0) {
		auto callback = _messageArrivalNotificationCallback;
		lock.unlock();
		if (callback) {
			callback();
		}
	}
};

void DarlingServer::MessageQueue::_notifyIfNotEmpty() {
	std::unique_lock lock(_lock);

	if (_messages.empty()) {
		return;
	}

	auto callback = _messageArrivalNotificationCallback;
	lock.unlock();
	if (callback) {
		callback();
	}
};

void DarlingServer::MessageQueue::pushAndSend(Message&& message, int socket) {
	{
		std::scoped_lock lock(_lock);
		_messages.push_back(std::move(message));
	}

	bool canSendMore;

	try {
		canSendMore = sendMany(socket);
	} catch (...) {
		// the messages are still queued; let the owner retry (and see the error) on its side
		_notifyIfNotEmpty();
		throw;
	}

	if (!canSendMore) {
		// the socket is full; the owner has to send the rest once it is writable again
		_notifyIfNotEmpty();
	}
};

std::optional<DarlingServer::Message> DarlingServer::MessageQueue::pop() {
	std::scoped_lock lock(_lock);
	if (_messages.size() > 0) {
		Message message = std::move(_messages.front());
		_messages.pop_front();
		return message;
	} else {
		return std::nullopt;
	}
};

static std::atomic<uint64_t> outgoingDropped{0};
static std::atomic<uint64_t> incomingDropped{0};

uint64_t DarlingServer::MessageQueue::outgoingDropCount() {
	return outgoingDropped;
};

uint64_t DarlingServer::MessageQueue::incomingDropCount() {
	return incomingDropped;
};

bool DarlingServer::MessageQueue::sendMany(int socket) {
	bool canSendMore = true;
	// run after `_lock` is released: a failure callback may wake a thread that pushes to this queue
	std::vector<std::pair<std::function<void(int)>, int>> failures;
	{
	std::scoped_lock lock(_lock);
	const bool wasOutOfMemory = _outOfMemory;
	_outOfMemory = false;
	struct mmsghdr mmsgs[16];
	size_t len = 0;
	int ret = 0;

	while (ret >= 0) {
		len = 0;
		for (size_t i = 0; i < _messages.size() && i < sizeof(mmsgs) / sizeof(*mmsgs); ++i) {
			mmsgs[i].msg_hdr = _messages[i].rawHeader();
			mmsgs[i].msg_len = 0;

			// some systems report EINVAL when sending to an address filled with null bytes.
			if (_messages[i].address().isEmpty()) {
				mmsgs[i].msg_hdr.msg_name = nullptr;
				mmsgs[i].msg_hdr.msg_namelen = 0;
			}

			++len;
		}

		if (len == 0) {
			break;
		}

		ret = sendmmsg(socket, mmsgs, len, MSG_DONTWAIT | MSG_NOSIGNAL);

		if (ret < 0) {
			const int err = errno;
			if (err == EAGAIN) {
				canSendMore = false;
				break;
			} else if (err == EINTR) {
				ret = 0;
			} else if (err == ENOBUFS || err == ENOMEM) {
				// logged once per stall, not at every retry
				if (!wasOutOfMemory) {
					static std::atomic<uint64_t> stalls{0};
					messageLog.error() << "Cannot send replies (" << strerror(err) << "); retrying shortly (" << ++stalls << " stalls so far)" << messageLog.endLog;
				}
				_outOfMemory = true;
				canSendMore = false;
				break;
			} else if (err == EBADF || err == ENOTSOCK || err == EFAULT) {
				throw std::system_error(err, std::generic_category(), "Failed to send messages through socket");
			} else {
				// sendmmsg reports an error only for the first message, so the failure belongs to that message's
				// destination (e.g. its peer died or its address is unusable); drop it and keep sending the rest.
				if (err == ENOENT || err == ECONNREFUSED) {
					// the client is gone, nobody waits for this reply
					messageLog.warning() << "Dropping outgoing message: " << strerror(err) << messageLog.endLog;
				} else {
					messageLog.error() << "Dropping outgoing message (its client gets no reply): " << strerror(err) << " (" << ++outgoingDropped << " so far)" << messageLog.endLog;
				}
				if (auto failureCb = _messages.front().sendFailureCallback()) {
					failures.emplace_back(std::move(failureCb), err);
				}
				_messages.pop_front();
				ret = 0;
			}
		}

		for (size_t i = 0; i < ret; ++i) {
			auto cb = _messages.front().sendNotificationCallback();
			_messages.pop_front();
			if (cb) {
				cb();
			}
		}
	}
	}

	for (auto& [failureCb, err] : failures) {
		try {
			failureCb(err);
		} catch (const std::exception& e) {
			messageLog.error() << "Send failure callback threw: " << e.what() << messageLog.endLog;
		} catch (...) {
			messageLog.error() << "Send failure callback threw an unknown exception" << messageLog.endLog;
		}
	}

	return canSendMore;
};

int DarlingServer::MessageQueue::retryTimeoutMs() const {
	static constexpr int outOfMemoryMs = 2;
	std::scoped_lock lock(_lock);
	return (_outOfMemory && !_messages.empty()) ? outOfMemoryMs : -1;
};

static bool isConnectionBased(int socket) {
	int type = 0;
	socklen_t length = sizeof(type);
	return getsockopt(socket, SOL_SOCKET, SO_TYPE, &type, &length) == 0 && type != SOCK_DGRAM;
};

bool DarlingServer::MessageQueue::receiveMany(int socket) {
	bool canReadMore = true;
	std::unique_lock lock(_lock);
	struct mmsghdr mmsgs[std::tuple_size<decltype(_receiveSlots)>::value];
	int ret = 0;

	while (ret >= 0) {
		for (size_t i = 0; i < _receiveSlots.size(); ++i) {
			if (!_receiveSlots[i]) {
				_receiveSlots[i].emplace();
			}
			mmsgs[i].msg_hdr = _receiveSlots[i]->rawHeader();
			mmsgs[i].msg_len = 0;
		}

		ret = recvmmsg(socket, mmsgs, sizeof(mmsgs) / sizeof(*mmsgs), MSG_CMSG_CLOEXEC | MSG_DONTWAIT, nullptr);

		// a short batch means the socket was drained; the listener is edge-triggered, so anything arriving later wakes us again
		bool drained = ret >= 0 && (size_t)ret < sizeof(mmsgs) / sizeof(*mmsgs);

		if (ret < 0) {
			if (errno == EAGAIN) {
				canReadMore = false;
				break;
			} else if (errno == EINTR) {
				ret = 0;
			} else {
				throw std::system_error(errno, std::generic_category(), "Failed to receive messages through socket");
			}
		}

		size_t received = ret;

		// give every received message its header before anything below can throw,
		// so that each one owns the descriptors it carries
		for (size_t i = 0; i < received; ++i) {
			_receiveSlots[i]->rawHeader() = mmsgs[i].msg_hdr;
		}

		// the slots that received a message are emptied in any case (moved into the queue, dropped, or on an exception),
		// which also closes the descriptors of a message that is not queued
		struct SlotRelease {
			decltype(_receiveSlots)& slots;
			size_t count;
			~SlotRelease() {
				for (size_t i = 0; i < count; ++i) {
					slots[i].reset();
				}
			};
		} release { _receiveSlots, received };

		for (size_t i = 0; i < received; ++i) {
			auto& message = *_receiveSlots[i];
			if (mmsgs[i].msg_len == 0 && isConnectionBased(socket)) {
				// the peer closed its end: from here on every receive succeeds with an empty message, so the batch is
				// full and EAGAIN never comes. The owner of the socket is told by EPOLLHUP
				drained = true;
				break;
			}
			if (mmsgs[i].msg_hdr.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) {
				// body or descriptor set did not fit; dropping it here lets its destructor close the received descriptors
				messageLog.error() << "Dropping incoming message that did not fit the receive buffer (flags " << mmsgs[i].msg_hdr.msg_flags << "; its client gets no reply; " << ++incomingDropped << " so far)" << messageLog.endLog;
				continue;
			}
			message.data().resize(mmsgs[i].msg_len);
			message.setAddress(Address(*(const struct sockaddr_un*)mmsgs[i].msg_hdr.msg_name, mmsgs[i].msg_hdr.msg_namelen));
			_messages.push_back(std::move(message));
		}

		if (drained) {
			canReadMore = false;
			break;
		}
	}

	if (_messages.size() > 0) {
		auto callback = _messageArrivalNotificationCallback;
		lock.unlock();
		if (callback) {
			callback();
		}
	}

	return canReadMore;
};

void DarlingServer::MessageQueue::setMessageArrivalNotificationCallback(std::function<void()> messageArrivalNotificationCallback) {
	std::unique_lock lock(_lock);
	_messageArrivalNotificationCallback = messageArrivalNotificationCallback;
};

bool DarlingServer::MessageQueue::empty() const {
	std::unique_lock lock(_lock);
	return _messages.empty();
};
