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

#define _GNU_SOURCE 1
#include <darlingserver/launch-requirement.h>
#include <signal.h>
#include <darlingserver/call.hpp>
#include <darlingserver/server.hpp>
#include <sys/uio.h>
#include <cstddef>
#include <atomic>
#include <array>
#include <optional>

#include <darlingserver/logging.hpp>
#include <darlingserver/duct-tape.h>
#include <darlingserver/config.hpp>
#include <sys/fcntl.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <darlingserver/mach-sq.h>
#include <darlingserver/rpc-ring-lane.hpp>
#include <darlingserver/kernel-control.hpp>
#include <darlingserver/necp.hpp>
#include <darlingserver/route-socket.hpp>
#include <darlingserver/kqchan.hpp>
#include <darlingserver/system-config.hpp>
#include <darlingserver/platform-identity.hpp>
#include <darlingserver/iosurface.hpp>
#include <darlingserver/code-signing.hpp>
#include <darlingserver/trust-store.hpp>
#include <darling-config.h>
#include <kern/cs_blobs.h>
#include <limits.h>
#include <endian.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <list>
#include <optional>
#include <map>
#include <mutex>
#include <sys/stat.h>
#include <algorithm>
#include <tuple>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#ifndef F_SEAL_FUTURE_WRITE
	#define F_SEAL_FUTURE_WRITE 0x0010 // Linux 5.1; older C libraries do not name it
#endif

static DarlingServer::Log callLog("calls");

DarlingServer::Log DarlingServer::Call::rpcReplyLog("replies");

// The sender is from another build. No reply suits every such client, and one that ignores errors retries or hangs.
static void rejectForeignGuest(pid_t pid, uint32_t number) {
	// the executable is always mldr; argv[0] says which program it is
	std::string program;
	std::ifstream commandLine("/proc/" + std::to_string(pid) + "/cmdline");
	std::getline(commandLine, program, '\0');
	// the guest chooses it: keep the log line short and one line
	program.resize(std::min<size_t>(program.size(), 64));
	std::replace_if(program.begin(), program.end(), [](unsigned char c) { return std::iscntrl(c); }, '?');

	char hex[11];
	snprintf(hex, sizeof(hex), "0x%08x", number);
	const bool isLaunchd = pid == DarlingServer::Server::sharedInstance().launchdPID();
	callLog.error() << "PID " << pid << " (" << program << ") is from another build than this darlingserver (call " << hex
		<< "); it is killed" << (isLaunchd ? ", and the server exits because it is launchd" : "")
		<< ". Rebuild all of Darling from one source" << callLog.endLog;

	if (pid <= 1 || pid == getpid()) {
		return;
	}
	kill(pid, SIGKILL);

	// without launchd the launcher would only time out; exit() would run static destructors under the worker threads
	if (isLaunchd) {
		_exit(1);
	}
}

std::shared_ptr<DarlingServer::Call> DarlingServer::Call::callFromMessage(Message&& requestMessage) {
	if (requestMessage.data().size() < sizeof(dserver_rpc_callhdr_t)) {
		throw std::invalid_argument("Message buffer was too small for call header");
	}

	dserver_rpc_callhdr_t* header = reinterpret_cast<dserver_rpc_callhdr_t*>(requestMessage.data().data());
	std::shared_ptr<Call> result = nullptr;
	std::shared_ptr<Process> process = nullptr;
	std::shared_ptr<Thread> thread = nullptr;

	static const uid_t serverUid = getuid();

	// first, make sure we know this call number
	switch (header->number) {
		case dserver_callnum_s2c:
		case dserver_callnum_push_reply:
		DSERVER_VALID_CALLNUM_CASES
			break;

		default: {
			if (requestMessage.uid() != serverUid) {
				throw std::invalid_argument("Invalid call number");
			}
			// a client built for a newer server: it gets an error for this call instead of waiting for ever
			Message reply(sizeof(dserver_rpc_replyhdr_t), 0);
			reply.setAddress(requestMessage.address());
			auto replyHeader = reinterpret_cast<dserver_rpc_replyhdr_t*>(reply.data().data());
			replyHeader->number = header->number;
			replyHeader->code = -ENOSYS;
			callLog.error() << "Unknown call number " << static_cast<uint32_t>(header->number) << " from PID " << requestMessage.pid() << ", answered with ENOSYS" << callLog.endLog;
			Server::sharedInstance().sendMessage(std::move(reply));
			return nullptr;
		}
	}

	if (requestMessage.uid() != serverUid) {
		throw std::runtime_error("System-reported message UID != darlingserver UID");
	}

	// checkin is number 1 in every build; the size is checked first, so that the body of another layout is not read
	if (header->number == dserver_callnum_checkin &&
		(requestMessage.data().size() != sizeof(dserver_rpc_call_checkin_t) ||
		 reinterpret_cast<dserver_rpc_call_checkin_t*>(header)->body.abi != dserver_rpc_checkin_abi)) {
		rejectForeignGuest(requestMessage.pid(), header->number);
		return nullptr;
	}

	if ((header->number & DSERVER_CALL_UNMANAGED_FLAG) == 0) {
		// now let's lookup (and possibly create) the process and thread making this call
		process = processRegistry().registerIfAbsent(header->pid, [&]() {
			std::shared_ptr<Process> tmp = nullptr;

			FD lifetimePipe;
			bool forkChild = false;
			Process::NSID forkParentNSID = 0;

			if (header->number == dserver_callnum_checkin) {
				auto checkinCall = reinterpret_cast<dserver_rpc_call_checkin_t*>(header);
				if (checkinCall->body.lifetime_listener_pipe != -1) {
					lifetimePipe = FD(requestMessage.extractDescriptorAtIndex(checkinCall->body.lifetime_listener_pipe));
					checkinCall->body.lifetime_listener_pipe = -1;
				}
				forkChild = checkinCall->body.is_fork;
				forkParentNSID = checkinCall->body.parent_pid;
			}

			try {
				tmp = std::make_shared<Process>(requestMessage.pid(), header->pid, static_cast<Process::Architecture>(header->architecture), std::move(lifetimePipe), forkChild, forkParentNSID);
			} catch (std::system_error e) {
				return tmp;
			}

			Server::sharedInstance().monitorProcess(tmp);
			return tmp;
		});

		if (!process) {
			static std::atomic<uint64_t> unanswered_process{0};
			callLog.error() << "Received call from non-existent process? Its client gets no reply (" << ++unanswered_process << " so far)" << callLog.endLog;

			// ignore this call
			// TODO: instead of ignoring it, we should return a generic reply indicating `-ESRCH` or something like that.
			return nullptr;
		}

		// checked before thread registration so a rejected message cannot change a thread's reply address
		if (process->id() != requestMessage.pid()) {
			throw std::runtime_error("System-reported message PID != darlingserver-recorded PID");
		}

		bool newThread = false;
		thread = threadRegistry().registerIfAbsent(header->tid, [&]() {
			std::shared_ptr<Thread> tmp = nullptr;

			void* stackHint = nullptr;

			if (header->number == dserver_callnum_checkin) {
				auto checkinCall = reinterpret_cast<dserver_rpc_call_checkin_t*>(header);
				stackHint = reinterpret_cast<void*>(checkinCall->body.stack_hint);
			}

			try {
				tmp = std::make_shared<Thread>(process, header->tid, stackHint);
			} catch (std::system_error e) {
				return tmp;
			}

			tmp->setAddress(requestMessage.address());
			tmp->registerWithProcess();
			newThread = true;
			return tmp;
		});

		if (newThread && process->isDead()) {
			// the process died before the thread was registered with it, so its death did not reach the thread
			thread->notifyDead();
			return nullptr;
		}

		if (!thread) {
			static std::atomic<uint64_t> unanswered_thread{0};
			callLog.error() << "Received call from non-existent thread? Its client gets no reply (" << ++unanswered_thread << " so far)" << callLog.endLog;

			// ignore this call
			// TODO: instead of ignoring it, we should return a generic reply indicating `-ESRCH` or something like that.
			return nullptr;
		}

		if (thread->process() != process) {
			throw std::runtime_error("Message TID belongs to a different process");
		}

		thread->setAddress(requestMessage.address());
	}

	if (callLog.enabled(Log::Type::Debug)) {
		auto pidString = (process) ? (std::to_string(process->id()) + " (" + std::to_string(process->nsid()) + ")") : (std::to_string(header->pid) + " (-1)");
		auto tidString = (thread) ? (std::to_string(thread->id()) + " (" + std::to_string(thread->nsid()) + ")") : (std::to_string(header->tid) + " (-1)");
		callLog.debug() << "Received call #" << header->number << " (" << dserver_callnum_to_string(header->number) << ") from PID " << pidString << ", TID " << tidString << callLog.endLog;
	}

	if (header->number == dserver_callnum_s2c) {
		// this is an S2C reply

		std::optional<Thread::S2CStaleCall> stale = std::nullopt;
		bool accepted = false;

		if (requestMessage.data().size() >= sizeof(dserver_s2c_replyhdr_t)) {
			const uint32_t sequence = reinterpret_cast<const dserver_s2c_replyhdr_t*>(requestMessage.data().data())->sequence;
			std::unique_lock lock(thread->_rwlock);

			if (thread->_s2cCallInFlight && !thread->_s2cReply && sequence == thread->_s2cSequence) {
				thread->_s2cReply = std::move(requestMessage);
				accepted = true;
			} else {
				// a call whose wait was interrupted; nobody is waiting for its reply any more
				auto& calls = thread->_s2cStaleCalls;
				auto it = std::find_if(calls.begin(), calls.end(), [&](const auto& call) { return call.sequence == sequence; });
				if (it != calls.end()) {
					stale = *it;
					calls.erase(it);
				}
			}
		}

		if (accepted) {
			dtape_semaphore_up(thread->_s2cReplySempahore);
		} else if (stale) {
			callLog.debug() << "Discarding reply to an abandoned S2C call" << callLog.endLog;
			if (stale->mappingLength > 0) {
				// nobody will use the memory the abandoned mmap call mapped; it is unmapped before the next S2C call
				thread->_s2cNoteStaleMapping(requestMessage, stale->mappingLength, stale->mappingReusable);
			}
			if (stale->usedInterrupt) {
				// the client's S2C interrupt handler is waiting for us to let it go
				dtape_semaphore_up(thread->_s2cInterruptExitSemaphore);
			}
		} else {
			// a misbehaving client can send a reply nobody asked for; dropping it is the only safe thing to do
			callLog.error() << "Received unexpected S2C reply; ignoring it" << callLog.endLog;
		}

		return nullptr;
	} else if (header->number == dserver_callnum_push_reply) {
		// this is a reply push
		// (used to send interrupted replies back to the server)

		auto pushReplyCall = reinterpret_cast<const dserver_rpc_call_push_reply_t*>(requestMessage.data().data());
		Message replyToSave(pushReplyCall->reply_size, 0);

		// extract the reply-push synchronization pipe
		// owned here so it is closed on every exit; the client is blocked on the read end and EOF releases it
		FD pipeDesc(requestMessage.extractDescriptorAtIndex(requestMessage.descriptors().size() - 1));
		char tmp = 1;

		if (!pipeDesc) {
			throw std::runtime_error("Failed to extract reply-push synchronization pipe");
		}

		if (!process->readMemory(pushReplyCall->reply, replyToSave.data().data(), pushReplyCall->reply_size)) {
			throw std::runtime_error("Failed to read client-pushed reply body");
		}

		replyToSave.replaceDescriptors(requestMessage.descriptors());
		requestMessage.replaceDescriptors({});

		replyToSave.setAddress(requestMessage.address());

		bool pending = false;
		{
			std::unique_lock lock(thread->_rwlock);
			// the client can push more than one reply: e.g. when a signal arrives while it waits for the reply to
			// interrupt_exit, the new interrupt_enter sees both that reply and the reply to the call the first signal
			// interrupted (sent after interrupt_exit). all of them are kept, in order.
			// the client pushes replies only while it waits for the reply to its latest interrupt_enter, so they belong to
			// that interrupt. if we haven't started handling it yet, keep them for it.
			if ((thread->_pendingCall && thread->_pendingCall->number() == Call::Number::InterruptEnter) || !thread->_pendingInterrupts.empty()) {
				// this means the client got interrupted after we had already sent a reply for the interrupted call,
				// the client saw this unexpected reply while waiting for interrupt_enter to respond and sent it back to us,
				// and we received both calls (interrupt_enter and push_reply) at the same time.
				// the interrupt_enter can also still be queued behind the call that sent the reply (see `Thread::setPendingCall`):
				// the call has replied, but the interrupt is only scheduled once the call's microthread returns. the reply must
				// not go to an interrupt that is already being handled: with none, it would be dropped (and the client would
				// wait for it forever); for a nested interrupt, it would only be sent once the outer interrupt exits.
				thread->_pendingSavedReplies.push_back(std::move(replyToSave));
				pending = true;
			} else {
				if (thread->_interrupts.empty()) {
					throw std::runtime_error("Client tried to push reply outside of interrupt");
				}
				thread->_interrupts.top().savedReplies.push_back(std::move(replyToSave));
			}
		}

		callLog.debug() << *thread << ": Saved client-pushed reply (" << (pending ? "pending" : "normal") << ")" << callLog.endLog;

		// write a byte to the pipe so the caller can continue
		write(pipeDesc.fd(), &tmp, sizeof(tmp));

		return nullptr;
	}

	uint32_t rpcRingOffer = 0;
	if (header->number == dserver_callnum_host_self_trap &&
		requestMessage.data().size() == sizeof(dserver_rpc_call_host_self_trap_t) + sizeof(dserver_rpc_ring_offer) &&
		requestMessage.descriptors().empty()) {
		dserver_rpc_ring_offer offer;
		memcpy(&offer, requestMessage.data().data() + sizeof(dserver_rpc_call_host_self_trap_t), sizeof(offer));
		if (offer.magic == DSERVER_RPC_RING_MAGIC &&
			(offer.version == DSERVER_RPC_RING_VERSION || offer.version == DSERVER_RPC_RING_FUTEX_VERSION)) {
			rpcRingOffer = offer.version;
		}
	}

	// finally, let's construct the call class

	#define CALL_CASE(_callName, _className) \
		case dserver_callnum_ ## _callName: { \
			if (requestMessage.data().size() < sizeof(dserver_rpc_call_ ## _callName ## _t)) { \
				throw std::invalid_argument("Message buffer was too small for dserver_call_" #_callName "_t"); \
			} \
			result = std::make_shared<_className>(thread, reinterpret_cast<dserver_rpc_call_ ## _callName ## _t*>(header), std::move(requestMessage)); \
		} break;

	switch (header->number) {
		DSERVER_CONSTRUCT_CASES

		default:
			throw std::invalid_argument("Invalid call number");
	}

	#undef CALL_CASE

	result->_rpcRingOffer = rpcRingOffer;

	if (thread) {
		try {
			thread->setPendingCall(result);
		} catch (const std::exception& ex) {
			// A competing call was rejected before it entered a thread slot. Reply -EAGAIN so the
			// guest can retry instead of unwinding to the server's top-level guard and dying.
			callLog.error() << "setPendingCall rejected call (number " << header->number
				<< "): " << ex.what() << "; replying -EAGAIN instead of dropping" << callLog.endLog;
			result->markArmingRefused();
			result->sendBasicReply(-EAGAIN);
			return nullptr;
		}
		return result;
	} else {
		Thread::kernelAsync([result]() {
			result->processCall();
		});
		return nullptr;
	}
};

bool DarlingServer::Call::submitRingRequest(const std::shared_ptr<Thread>& thread,
	const std::shared_ptr<RpcRingLane>& lane, dserver_rpc_callhdr_t header)
{
	auto process = thread->process();
	if (!process) {
		return false;
	}
	header.pid = process->nsid();
	header.tid = thread->nsid();
	header.architecture = static_cast<dserver_rpc_architecture_t>(process->architecture());

	std::shared_ptr<Call> call;
	switch (header.number) {
		case dserver_callnum_host_self_trap: {
			dserver_rpc_call_host_self_trap_t request{};
			request.header = header;
			call = std::make_shared<HostSelfTrap>(thread, &request, Message(0, 0));
			break;
		}
		case dserver_callnum_thread_self_trap: {
			dserver_rpc_call_thread_self_trap_t request{};
			request.header = header;
			call = std::make_shared<ThreadSelfTrap>(thread, &request, Message(0, 0));
			break;
		}
		default:
			return false;
	}
	call->_rpcRingReply = lane;
	if (!thread->armRingCall(call, lane)) {
		return false;
	}
	Server::sharedInstance().dispatchRingCall(thread);
	return true;
}

DarlingServer::Call::Call(std::shared_ptr<Thread> thread, Address replyAddress, dserver_rpc_callhdr_t* callHeader):
	_thread(thread),
	_replyAddress(replyAddress),
	_header(*callHeader)
	{};

DarlingServer::Call::~Call() {};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Call::thread() const {
	return _thread.lock();
};

void DarlingServer::Call::sendBasicReply(int resultCode) {
	throw std::runtime_error("This call cannot send a basic reply");
};

void DarlingServer::Call::sendBSDReply(int resultCode, uint32_t returnValue) {
	throw std::runtime_error("This call cannot send a BSD reply");
};

bool DarlingServer::Call::isXNUTrap() const {
	return false;
};

bool DarlingServer::Call::isBSDTrap() const {
	return false;
};

void DarlingServer::Call::sendReply(Message&& reply) {
	Server::sharedInstance().sendMessage(std::move(reply));
};

void DarlingServer::Call::publishFinalReply(Message&& reply) {
	sendReply(std::move(reply));
};

//
// call processing
//

/*
 *
 * A note about RPC wrappers:
 *
 * The auto-generated RPC wrappers provide both client-side wrappers as well as server-side wrappers.
 * The server-side wrappers automatically handle a few things like replies and descriptors.
 *
 * Replies:
 * The RPC wrappers provide a custom `_sendReply` method specific to each call class.
 * This method takes the result/status code as its first parameter followed by the return parameters
 * specified in the call interface. When a call is done processing, it simply calls `_sendReply` with the necessary
 * parameters and the RPC wrappers will take care of setting up the message and loading it onto the reply queue
 * for the server to send it out.
 *
 * Descriptors:
 * The RPC wrappers automatically handle ownership of descriptors, both incoming and outgoing.
 *
 * Incoming descriptors are extracted from the message and ownership is moved into the call instance.
 * The call processing code can use the descriptor however it likes while the call instance is still alive.
 * If it would like to move ownership out of the call instance, it can set the descriptor in the `_body` to `-1`.
 * Descriptors still left in the `_body` when the call instance is destroyed are automatically closed.
 *
 * Ownership of outgoing descriptors is passed into the reply message. In other words, when a descriptor
 * is given to `_sendReply`, the call instance loses ownership of that descriptor. If the call instance
 * would like to retain ownership, it should `dup()` the descriptor and pass the `dup()`ed descriptor to `_sendReply` instead.
 *
 */

void DarlingServer::Call::Checkin::processCall() {
	// the Call instance creation already took care of registering the process and thread.

	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			// the process needs to know when the checkin occurs, in case it has a pending replacement
			// and also to notify its parent about when the fork is complete
			process->notifyCheckin(static_cast<Process::Architecture>(_header.architecture), _body.is_fork, thread->nsid() == process->nsid());
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

using SpawnPorts = std::unique_ptr<dtape_spawn_port_actions_t, decltype(&dtape_spawn_port_actions_destroy)>;

static int watchExecCheckout(const std::shared_ptr<DarlingServer::Process>& process, int& pipe,
		bool managed, std::optional<DarlingServer::Process::SpawnExecOptions> options,
		uint64_t& generation, SpawnPorts* actions = nullptr) {
	using namespace DarlingServer;

	int flags = fcntl(pipe, F_GETFL);
	if (flags < 0 || fcntl(pipe, F_SETFL, flags | O_NONBLOCK) < 0) {
		return -errno;
	}

	auto fd = std::make_shared<FD>(pipe);
	pipe = -1;
	auto checkout = process->noteExecCheckout(managed, options);
	if (!checkout) {
		return -EBUSY;
	}
	generation = *checkout;
	if (actions) {
		actions->release(); // The checkout owns the prepared actions until commit or cancellation.
	}

	// Record checkout before replying, so the new image can check in before the
	// monitor handles the old image's exec pipe.
	std::weak_ptr<Process> weakProcess = process;
	auto onHangUp = [fd, weakProcess, managed, generation](std::shared_ptr<Monitor> monitor, Monitor::Event) {
		Server::sharedInstance().removeMonitor(monitor);
		auto process = weakProcess.lock();
		if (!process) {
			return;
		}

		char failure;
		int result = read(fd->fd(), &failure, sizeof(failure));
		if (result < 0) {
			throw std::system_error(errno, std::generic_category(), "Failed to read from exec listener pipe");
		}
		if (result > 0) {
			process->noteExecFailed(generation, managed);
		} else if (!managed) {
			process->notifyDead();
		}
	};
	int error = 0;
	try {
		Server::sharedInstance().addMonitor(std::make_shared<Monitor>(
			fd, Monitor::Event::HangUp, false, true, onHangUp));
	} catch (const std::system_error& failure) {
		error = failure.code().value();
	} catch (const std::bad_alloc&) {
		error = ENOMEM;
	} catch (const std::length_error&) {
		error = ENOMEM;
	}
	if (error != 0) {
		process->noteExecFailed(generation, managed);
	}
	return -error;
}

void DarlingServer::Call::SpawnExecCheckout::processCall() {
	uint64_t generation = 0;
	auto checkout = [&]() -> int {
		if (_body.dataless_policy < -1 || _body.dataless_policy > 1 ||
				(_body.dataless_policy == -1 && !_body.ports_ticket && !_body.requirement_size && !_body.disclaim)) {
			return -EINVAL;
		}
		if (_body.requirement_size &&
				(_body.requirement_size < 2 || _body.requirement_size > DSERVER_LAUNCH_REQUIREMENT_MAX)) {
			return -EINVAL;
		}
		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (!process) {
			return -ESRCH;
		}

		Process::SpawnExecOptions options;
		if (_body.requirement_size) {
			std::vector<uint8_t> bytes(_body.requirement_size);
			iovec destination{bytes.data(), bytes.size()};
			iovec source{reinterpret_cast<void*>(static_cast<uintptr_t>(_body.requirement)), bytes.size()};
			ssize_t copied = process_vm_readv(process->id(), &destination, 1, &source, 1, 0);
			if (copied < 0 || static_cast<size_t>(copied) != bytes.size()) {
				return copied < 0 ? -errno : -EFAULT;
			}
			options.launchRequirement = std::move(bytes);
		}
		if (_body.dataless_policy != -1) {
			options.datalessPolicy = _body.dataless_policy == 1;
		}
		// This only affects the caller itself, and only once its next image runs.
		options.disclaimResponsibility = _body.disclaim;
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		if (_body.ports_ticket) {
			std::unique_lock lock(thread->_rwlock);
			if (thread->_dead) {
				return -ESRCH;
			}
			if (!thread->_spawnPorts || thread->_spawnPorts->ticket != _body.ports_ticket) {
				return -ENOENT;
			}
			actions.reset(thread->_takeSpawnPortsLocked());
			options.portActions = actions.get();
		}

		int code = watchExecCheckout(process, _body.exec_listener_pipe, true, options, generation, &actions);
		if (code == 0) {
			std::unique_lock lock(thread->_rwlock);
			actions.reset(thread->_takeSpawnPortsLocked());
		}
		return code;
	};
	int code = checkout();
	_sendReply(code, generation);
};

void DarlingServer::Call::SpawnExecCancel::processCall() {
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->cancelSpawnExec(_body.generation);
			_sendReply(0);
			return;
		}
	}
	_sendReply(-ESRCH);
};

// Read through the recorded proc directory rather than reopening a numeric PID or TID.
// The directory continues to refer to the same Linux task if its ID is reused.
static std::optional<pid_t> liveProcParent(int procDirectory) {
	if (procDirectory < 0) {
		return std::nullopt;
	}
	DarlingServer::FD stat(openat(procDirectory, "stat", O_RDONLY | O_CLOEXEC));
	if (!stat) {
		return std::nullopt;
	}

	char buffer[512];
	ssize_t bytes;
	do {
		bytes = read(stat.fd(), buffer, sizeof(buffer) - 1);
	} while (bytes < 0 && errno == EINTR);
	if (bytes <= 0) {
		return std::nullopt;
	}
	buffer[bytes] = '\0';

	// comm is parenthesized and can itself contain parentheses.
	const char* fields = std::strrchr(buffer, ')');
	char state;
	pid_t parent;
	if (!fields || std::sscanf(fields + 1, " %c %d", &state, &parent) != 2 ||
	    state == 'Z' || state == 'X' || state == 'x') {
		return std::nullopt;
	}
	return parent;
}

void DarlingServer::Call::SpawnPortsPrepare::processCall() {
	uint64_t ticket = 0;
	auto prepare = [&]() -> int {
		// A 16 KiB Darwin port-action block holds at most 682 action records.
		std::array<uint32_t, 682> names;
		if (_body.bootstrap_count > names.size() || _body.registered_count > names.size() - _body.bootstrap_count) {
			return -EINVAL;
		}
		const uint32_t count = _body.bootstrap_count + _body.registered_count;
		const size_t size = count * sizeof(names[0]);
		if (count != 0 && (_body.names == 0 || _body.names > UINTPTR_MAX - (size - 1))) {
			return -EFAULT;
		}

		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (!process || process->isDead() || thread->id() <= 0 || process->procDirectory() < 0) {
			return -ESRCH;
		}
		auto threadPath = "task/" + std::to_string(thread->id());
		FD origin(openat(process->procDirectory(), threadPath.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
		if (!liveProcParent(origin.fd())) {
			return -ESRCH;
		}

		// Unlike Process::readMemory, require a complete snapshot before interpreting any names.
		iovec local{names.data(), size};
		iovec remote{reinterpret_cast<void*>(static_cast<uintptr_t>(_body.names)), size};
		ssize_t bytes = process_vm_readv(process->id(), &local, 1, &remote, 1, 0);
		if (bytes < 0) {
			return -errno;
		}
		if (static_cast<size_t>(bytes) != size) {
			return -EFAULT;
		}
		const bool bigEndian = process->architecture() == Process::Architecture::PPC;
		for (uint32_t i = 0; i < count; ++i) {
			names[i] = bigEndian ? be32toh(names[i]) : le32toh(names[i]);
		}

		dtape_spawn_port_actions_t* actions;
		int code = dtape_spawn_port_actions_prepare(names.data(), _body.bootstrap_count,
			_body.registered_count, &actions);
		if (code != 0) {
			return code;
		}
		SpawnPorts prepared(actions, dtape_spawn_port_actions_destroy);

		uint64_t candidate;
		do {
			do {
				bytes = getrandom(&candidate, sizeof(candidate), 0);
			} while (bytes < 0 && errno == EINTR);
			if (bytes != static_cast<ssize_t>(sizeof(candidate))) {
				return bytes < 0 ? -errno : -EIO;
			}
		} while (candidate == 0);

		std::unique_lock lock(thread->_rwlock);
		if (thread->_dead) {
			return -ESRCH;
		}
		if (thread->_spawnPorts) {
			return -EBUSY;
		}
		thread->_spawnPorts.emplace(Thread::PendingSpawnPorts{
			candidate, prepared.release(), process->id(), std::move(origin),
		});
		ticket = candidate;
		return 0;
	};
	int result = prepare();
	_sendReply(result, ticket);
};

void DarlingServer::Call::SpawnPortsAddException::processCall() {
	auto add = [&]() -> int {
		auto thread = _thread.lock();
		if (!thread) {
			return -ESRCH;
		}
		// Copying a right can suspend this thread, which takes its lock, so the actions are taken out meanwhile.
		std::optional<Thread::PendingSpawnPorts> pending;
		{
			std::unique_lock lock(thread->_rwlock);
			if (!thread->_spawnPorts || thread->_spawnPorts->ticket != _body.ticket) {
				return -ENOENT;
			}
			pending.swap(thread->_spawnPorts);
		}
		SpawnPorts actions(pending->actions, dtape_spawn_port_actions_destroy);
		int result = dtape_spawn_port_actions_add_exception(actions.get(), _body.mask, _body.port, _body.behavior, _body.flavor);

		std::unique_lock lock(thread->_rwlock);
		if (thread->_dead) {
			return -ESRCH;
		}
		actions.release();
		thread->_spawnPorts.swap(pending);
		return result;
	};
	_sendReply(add());
};

void DarlingServer::Call::SpawnPortsApply::processCall() {
	auto apply = [&]() -> int {
		if (_body.parent_tid <= 0 || _body.ticket == 0) {
			return -EINVAL;
		}
		auto childThread = _thread.lock();
		auto child = childThread ? childThread->process() : nullptr;
		auto maybeOrigin = threadRegistry().lookupEntryByNSID(_body.parent_tid);
		auto origin = maybeOrigin ? *maybeOrigin : nullptr;
		if (!child || !origin) {
			return -ESRCH;
		}
		if (childThread->nsid() != child->nsid()) {
			return -EPERM;
		}
		const auto reportedParent = liveProcParent(child->procDirectory());
		if (!reportedParent) {
			return -ESRCH;
		}
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		std::unique_lock childLock(child->_rwlock);
		if (child->_dead) {
			return -ESRCH;
		}
		if (!child->_spawnPortsEligible) {
			return -EPERM;
		}
		{
			std::unique_lock originLock(origin->_rwlock);
			if (origin->_dead) {
				return -ESRCH;
			}
			auto& prepared = origin->_spawnPorts;
			if (!prepared || prepared->ticket != _body.ticket) {
				return -ENOENT;
			}
			if (*reportedParent != prepared->originPID) {
				return -EPERM;
			}
			if (!liveProcParent(prepared->origin.fd())) {
				return -ESRCH;
			}
			actions.reset(origin->_takeSpawnPortsLocked());
		}

		child->_spawnPortsEligible = false;
		auto* task = child->_dtapeTask;
		dtape_task_retain(task);
		// Setting a port can suspend this thread, which must not hold the lock then.
		childLock.unlock();
		int result = dtape_spawn_port_actions_apply(task, actions.get());
		dtape_task_release(task);
		return result;
	};
	_sendReply(apply());
};

void DarlingServer::Call::SpawnPortsCancel::processCall() {
	auto cancel = [&]() -> int {
		if (_body.ticket == 0) {
			return -EINVAL;
		}
		auto thread = _thread.lock();
		if (!thread) {
			return -ESRCH;
		}
		SpawnPorts actions(nullptr, dtape_spawn_port_actions_destroy);
		{
			std::unique_lock lock(thread->_rwlock);
			if (!thread->_spawnPorts) {
				return 0; // the child already consumed it, or teardown discarded it
			}
			if (thread->_spawnPorts->ticket != _body.ticket) {
				return -ENOENT;
			}
			actions.reset(thread->_takeSpawnPortsLocked());
		}
		return 0;
	};
	_sendReply(cancel());
};

void DarlingServer::Call::Checkout::processCall() {
	int code = 0;
	bool threadDied = false;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.exec_listener_pipe >= 0) {
				uint64_t generation;
				code = watchExecCheckout(process, _body.exec_listener_pipe, _body.executing_macho,
					std::nullopt, generation);
				if (code == 0) {
					dtape_spawn_port_actions_t* pending;
					{
						std::unique_lock lock(thread->_rwlock);
						pending = thread->_takeSpawnPortsLocked();
					}
					dtape_spawn_port_actions_destroy(pending);
				}
			} else {
				thread->notifyDead();
				threadDied = true;

				// if this was the last thread in the process, it'll be automatically unregistered
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	if (threadDied) {
		// A dead thread cannot send its reply, so reproduce the active-call cleanup
		// normally performed by Thread::pushCallReply before replying directly.
		auto self = shared_from_this();
		if (auto thread = _thread.lock()) {
			thread->deactivateCall(self);
		}
		_thread.reset();
		_sendReply(code);
		return;
	}

	_sendReply(code);
};

void DarlingServer::Call::VchrootPath::processCall() {
	int code = 0;
	size_t fullLength = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.buffer_size > 0) {
				auto path = process->vchrootPath();
				auto tmpstr = path.substr(0, _body.buffer_size - 1);
				auto len = std::min(tmpstr.length() + 1, _body.buffer_size);

				fullLength = path.length();

				if (!process->writeMemory(_body.buffer, tmpstr.c_str(), len, &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
};

void DarlingServer::Call::TaskSelfTrap::processCall() {
	const auto taskSelfPort = dtape_task_self_trap();
	_sendReply(0, taskSelfPort);
};

void DarlingServer::Call::HostSelfTrap::processCall() {
	const auto hostSelfPort = dtape_host_self_trap();
	static const uint32_t ringVersion = [] {
		const char* value = getenv("DSERVER_RPC_RING");
		if (value && strcmp(value, "2") == 0) {
			return DSERVER_RPC_RING_FUTEX_VERSION;
		}
		return value && strcmp(value, "1") == 0 ? DSERVER_RPC_RING_VERSION : 0U;
	}();
	if (_rpcRingOffer && ringVersion) {
		auto thread = _thread.lock();
		auto process = thread ? thread->process() : nullptr;
		if (process) {
			std::shared_ptr<RpcRingLane> lane;
			std::optional<Message> extendedReply;
			try {
				lane = std::make_shared<RpcRingLane>(thread, process->id(), std::min(ringVersion, _rpcRingOffer));
				if (thread->attachRpcRingLane(lane)) {
					extendedReply.emplace(sizeof(dserver_rpc_reply_host_self_trap_t), 2);
					extendedReply->setAddress(_replyAddress);
					auto* body = reinterpret_cast<dserver_rpc_reply_host_self_trap_t*>(extendedReply->data().data());
					body->header.number = dserver_callnum_host_self_trap;
					body->header.code = 0;
					body->body.port_name = hostSelfPort;
					lane->attach(*extendedReply);
				}
			} catch (const std::exception&) {
				if (lane) {
					thread->dropRpcRingLane(lane.get());
				}
				extendedReply.reset();
			}
			if (extendedReply) {
				thread->pushCallReply(shared_from_this(), std::move(*extendedReply));
				return;
			}
		}
	}
	_sendReply(0, hostSelfPort);
};

void DarlingServer::Call::ThreadSelfTrap::processCall() {
	const auto threadSelfPort = dtape_thread_self_trap();
	_sendReply(0, threadSelfPort);
};

void DarlingServer::Call::MachReplyPort::processCall() {
	const auto machReplyPort = dtape_mach_reply_port();
	_sendReply(0, machReplyPort);
};

void DarlingServer::Call::Kprintf::processCall() {
	static auto kprintfLog = Log("kprintf");
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			char* tmp = (char*)malloc(_body.string_length + 1);

			if (tmp) {
				if (process->readMemory(_body.string, tmp, _body.string_length, &code)) {
					size_t len = _body.string_length;

					// strip trailing whitespace
					while (len > 0 && isspace(tmp[len - 1])) {
						--len;
					}
					tmp[len] = '\0';

					kprintfLog.info() << tmp << kprintfLog.endLog;
				} else {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				}

				free(tmp);
			} else {
				code = -ENOMEM;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

// A process that was started suspended asks this once at start-up and stops itself if the answer is yes
// (it stays "stopped at start" until it asks again after being resumed, and then gets "no").
void DarlingServer::Call::StartedSuspended::processCall() {
	int code = 0;
	bool suspended = false;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (process->stoppedAtStart()) {
				process->setStoppedAtStart(false);
			} else {
				suspended = process->startSuspended();
				process->setStartSuspended(false);
				process->setStoppedAtStart(suspended);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, suspended);
};

void DarlingServer::Call::StoppedAtStart::processCall() {
	int code = 0;
	bool stopped = false;
	std::shared_ptr<Process> targetProcess = nullptr;

	if (_body.target == 0) {
		if (auto thread = _thread.lock()) {
			targetProcess = thread->process();
		}
	} else if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		targetProcess = *maybeTargetProcess;
	}

	if (targetProcess) {
		stopped = targetProcess->stoppedAtStart();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, stopped);
};

void DarlingServer::Call::StartStopWait::processCall() {
	int code = 0;
	int32_t pid = 0;
	int32_t event = 0;
	bool pending = false;
	const bool stopped = _body.flags & 1;
	const bool continued = _body.flags & 2;
	const bool consume = _body.flags & 4;
	std::shared_ptr<Process> caller = nullptr;

	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	if (!caller) {
		code = -ESRCH;
	} else if (_body.target > 0) {
		auto maybeTarget = processRegistry().lookupEntryByNSID(_body.target);
		if (maybeTarget && (*maybeTarget)->parentProcess() == caller) {
			auto found = (*maybeTarget)->startStopEvent(stopped, continued, consume);
			if (found != Process::StartStopEvent::None) {
				pid = _body.target;
				event = static_cast<int32_t>(found);
			}
			pending = (*maybeTarget)->startStopPending(stopped, continued);
		}
	} else {
		// the caller's children in pid order, so that `after` can walk through them
		std::vector<std::shared_ptr<Process>> children;
		for (auto& process: processRegistry().copyEntries()) {
			if (process->parentProcess() == caller) {
				children.push_back(process);
			}
		}
		std::sort(children.begin(), children.end(), [](const auto& a, const auto& b) {
			return a->nsid() < b->nsid();
		});
		for (auto& child: children) {
			if (child->startStopPending(stopped, continued)) {
				pending = true;
			}
			if (pid != 0 || static_cast<int32_t>(child->nsid()) <= _body.after) {
				continue;
			}
			auto found = child->startStopEvent(stopped, continued, consume);
			if (found != Process::StartStopEvent::None) {
				pid = child->nsid();
				event = static_cast<int32_t>(found);
			}
		}
	}

	_sendReply(code, pid, event, pending);
};

void DarlingServer::Call::DatalessMaterialization::processCall() {
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.set) {
				process->setDatalessMaterialization(_body.allow);
				_sendReply(0, _body.allow);
			} else {
				_sendReply(0, process->datalessMaterialization());
			}
			return;
		}
	}

	_sendReply(-ESRCH, false);
};

void DarlingServer::Call::PtraceClassic::processCall() {
	int code = 0;

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		code = _mediateTracing(*maybeTargetProcess);
		if (code == 0) {
			(*maybeTargetProcess)->setClassicTraced();
		}
	} else {
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PtraceResume::processCall() {
	int code = 0;
	bool classic = false;
	std::shared_ptr<Process> caller;

	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		auto target = *maybeTargetProcess;
		classic = target->classicTraced();
		if (classic) {
			code = (caller && caller == target->tracerProcess()) ? target->resumeClassicStop(_body.signal, _body.detach) : EPERM;
		}
	} else {
		// not negated, like the other errors of the tracing calls
		code = ESRCH;
	}

	_sendReply(code, classic);
};

void DarlingServer::Call::ChildReaped::processCall() {
	if (auto thread = _thread.lock()) {
		Process::noteTraceeStatus(_body.pid, thread->process(), _body.wait_status);
	}

	_sendReply(0);
};

void DarlingServer::Call::TakeTraceeStatus::processCall() {
	std::optional<int> status;

	if (auto thread = _thread.lock()) {
		status = Process::takeTraceeStatus(_body.target, thread->process());
	}

	_sendReply(0, status.has_value(), status.value_or(0));
};

void DarlingServer::Call::SignalsReported::processCall() {
	bool reported = false;

	if (_body.target == 0) {
		for (const auto& process: processRegistry().copyEntries()) {
			reported = reported || process->signalsReported();
		}
	} else if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		reported = (*maybeTargetProcess)->signalsReported();
	}

	_sendReply(0, reported);
};

void DarlingServer::Call::TakeSigexcStop::processCall() {
	int code = 0;
	int32_t signal = 0;

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		auto targetProcess = *maybeTargetProcess;
		std::shared_ptr<Process> caller;

		if (auto thread = _thread.lock()) {
			caller = thread->process();
		}

		if (caller && caller == targetProcess->tracerProcess()) {
			int bsdSignal = 0;
			std::shared_lock lock(targetProcess->_rwlock);

			// a process that is being torn down has no task any more
			if (!targetProcess->_dtapeTask) {
				code = -ESRCH;
			} else if (dtape_task_take_sigexc_stop(targetProcess->_dtapeTask, &bsdSignal)) {
				signal = bsdSignal;
			} else if (targetProcess->_classicTraced) {
				// all stops of a classically traced process are reported here, so wait4(2) must not report a Linux
				// stop of it a second time
				signal = -1;
			}
		} else {
			code = -EPERM;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, signal);
};

void DarlingServer::Call::GetTracer::processCall() {
	int code = 0;
	int32_t tracer = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (auto tracerProcess = process->tracerProcess()) {
				tracer = tracerProcess->nsid();
			} else {
				// leave `tracer` as 0
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, tracer);
};

void DarlingServer::Call::Uidgid::processCall() {
	int code = 0;
	int uid = -1;
	int gid = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			// HACK
			// we shouldn't need to access _dtapeTask; Process should provide a method for this (but it doesn't yet because i'm not sure how to make that API feel at-home in C++)
			dtape_task_uidgid(process->_dtapeTask, _body.new_uid, _body.new_gid, &uid, &gid);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, uid, gid);
};

void DarlingServer::Call::SetThreadHandles::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		thread->setThreadHandles(_body.pthread_handle, _body.dispatch_qaddr, _body.cancel_marked_addr);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::Vchroot::processCall() {
	int code = 0;

	// TODO: wrap all `processCall` calls in try-catch like this
	try {
		if (auto thread = _thread.lock()) {
			if (auto process = thread->process()) {
				// Allocation must succeed before consuming the call-owned fd.
				// Detach it before the setter can throw during preparation.
				auto directory = std::make_shared<FD>(_body.directory_fd);
				_body.directory_fd = -1;
				process->setVchrootDirectory(std::move(directory));
			} else {
				code = -ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} catch (const std::system_error& err) {
		code = -err.code().value();
	} catch (...) {
		code = std::numeric_limits<int>::min();
	}

	_sendReply(code);
};

void DarlingServer::Call::MldrPath::processCall() {
	int code = 0;
	uint64_t fullLength = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto mldrPath = Config::defaultMldrPath();
			auto tmpstr = mldrPath.substr(0, _body.buffer_size - 1);
			auto len = std::min(tmpstr.length() + 1, _body.buffer_size);

			fullLength = mldrPath.length();

			if (!process->writeMemory(_body.buffer, tmpstr.c_str(), len, &code)) {
				// writeMemory returns a positive error code, but we want a negative one
				code = -code;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
};

void DarlingServer::Call::ThreadGetSpecialReplyPort::processCall() {
	_sendReply(0, dtape_thread_get_special_reply_port());
};

void DarlingServer::Call::MkTimerCreate::processCall() {
	_sendReply(0, dtape_mk_timer_create());
};

void DarlingServer::Call::PthreadKill::processCall() {
	int code = 0;

	if (auto targetThread = Thread::threadForPort(_body.thread_port)) {
		try {
			int signal = _body.signal;
			auto process = targetThread->process();
			// SIGSTKFLT stands for a SIGSTOP that the target handles, in order to report it to its debugger. Without
			// one the kernel stops the process.
			if (signal == SIGSTKFLT && process && !process->signalsReported()) {
				signal = SIGSTOP;
			}
			targetThread->sendSignal(signal);
		} catch (std::system_error e) {
			code = -e.code().value();
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PthreadCanceled::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		code = thread->pthreadCanceled(_body.action);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PthreadTestcancel::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (!thread->pthreadTestcancel()) {
			code = -EINVAL;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PthreadMarkcancel::processCall() {
	int code = 0;

	auto thread = _thread.lock();
	auto targetThread = Thread::threadForPort(_body.thread_port);

	// like xnu, only accept threads of the caller's own task
	if (thread && targetThread && targetThread->process() && targetThread->process() == thread->process()) {
		// a thread that cancels itself is not waiting anywhere
		targetThread->pthreadMarkcancel(targetThread != thread);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::KqchanMachPortOpen::processCall() {
	int code = 0;
	int socket = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto kqchan = std::make_shared<Kqchan::MachPort>(process, _body.port_name, _body.receive_buffer, _body.receive_buffer_size, _body.saved_filter_flags);

			try {
				socket = kqchan->setup();
			} catch (std::system_error e) {
				code = -e.code().value();
			} catch (...) {
				// just report that we couldn't find the port
				code = -ESRCH;
			}

			// a kqchan whose setup failed has no socket for anything to monitor, so nothing would ever unregister it
			if (code == 0) {
				process->registerKqchan(kqchan);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, socket);
};

void DarlingServer::Call::KqchanProcOpen::processCall() {
	int code = 0;
	int socket = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			auto kqchan = std::make_shared<Kqchan::Process>(process, _body.pid, _body.flags);

			try {
				socket = kqchan->setup();
			} catch (std::system_error e) {
				code = -e.code().value();
			} catch (...) {
				// just report that we couldn't find the process
				code = -ESRCH;
			}

			// a kqchan whose setup failed has no socket for anything to monitor, so nothing would ever unregister it
			if (code == 0) {
				process->registerKqchan(kqchan);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, socket);
};

void DarlingServer::Call::FileportMakeport::processCall() {
	int code = 0;
	uint32_t portName = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.fd < 0) {
				code = -EBADF;
			} else {
				// the fileport takes ownership of the descriptor
				int fd = _body.fd;
				_body.fd = -1;

				switch (dtape_fileport_makeport(process->_dtapeTask, fd, &portName)) {
					case dtape_fileport_result_ok:
						break;
					case dtape_fileport_result_no_resources:
						code = -EAGAIN;
						break;
					case dtape_fileport_result_invalid_port:
						code = -EINVAL;
						break;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, portName);
};

void DarlingServer::Call::RegisterSharedMemory::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.memory < 0) {
				code = -EBADF;
			} else {
				// The task map takes ownership of the received descriptor.
				int memory = _body.memory;
				_body.memory = -1;
				code = -dtape_task_register_shared_memory(process->_dtapeTask, memory,
					_body.address, _body.size);
			}
		}
	}

	_sendReply(code);
};

void DarlingServer::Call::UnregisterSharedMemory::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = -dtape_task_unregister_shared_memory(process->_dtapeTask,
				_body.address, _body.size);
		}
	}

	_sendReply(code);
};

void DarlingServer::Call::FileportMakefd::processCall() {
	int code = 0;
	int fd = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			switch (dtape_fileport_makefd(process->_dtapeTask, _body.port_name, &fd)) {
				case dtape_fileport_result_ok:
					break;
				case dtape_fileport_result_no_resources:
					code = -EMFILE;
					break;
				case dtape_fileport_result_invalid_port:
					// not a send right to a fileport
					code = -EINVAL;
					break;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	// the reply takes ownership of the new descriptor
	_sendReply(code, fd);
};

void DarlingServer::Call::WorkIntervalCtl::processCall() {
	_sendReply(0, dtape_work_interval_ctl(_body.operation, _body.interval, _body.argument, _body.length));
};

void DarlingServer::Call::WorkIntervalInstance::processCall() {
	_sendReply(0, dtape_work_interval_instance(_body.phase, _body.interval, _body.start, _body.deadline,
		_body.finish, _body.complexity));
};

// one object of a shared message queue region: a sealed memfd the server keeps mapped read-write
static int makeSharedQueueObject(const char* name, size_t size, unsigned int seals, void** mapping) {
	int fd = memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (fd < 0) {
		return -errno;
	}
	if (ftruncate(fd, size) < 0) {
		int code = -errno;
		close(fd);
		return code;
	}
	void* map = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (map == MAP_FAILED) {
		int code = -errno;
		close(fd);
		return code;
	}
	// the server's mapping exists before F_SEAL_FUTURE_WRITE, so it stays writable while the task's can't be
	if (fcntl(fd, F_ADD_SEALS, seals) < 0) {
		int code = -errno;
		munmap(map, size);
		close(fd);
		return code;
	}
	*mapping = map;
	return fd;
};

void DarlingServer::Call::MachSqAttach::processCall() {
	int code = 0;
	int sFD = -1;
	int qFD = -1;
	void* sMap = nullptr;
	void* qMap = nullptr;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			// S is the server's (the task maps it read-only); Q is shared. neither can change size
			sFD = makeSharedQueueObject("darling-mach-sq-s", DSQ_S_SIZE,
				F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_FUTURE_WRITE | F_SEAL_SEAL, &sMap);
			if (sFD < 0) {
				code = sFD;
				sFD = -1;
			} else {
				qFD = makeSharedQueueObject("darling-mach-sq-q", DSQ_Q_SIZE,
					F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL, &qMap);
				if (qFD < 0) {
					code = qFD;
					qFD = -1;
				}
			}

			if (code == 0 && !dtape_sq_attach(process->_dtapeTask, sMap, qMap)) {
				code = -EEXIST;
			}

			if (code != 0) {
				if (sMap) {
					munmap(sMap, DSQ_S_SIZE);
				}
				if (qMap) {
					munmap(qMap, DSQ_Q_SIZE);
				}
				if (sFD >= 0) {
					close(sFD);
					sFD = -1;
				}
				if (qFD >= 0) {
					close(qFD);
					qFD = -1;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	// the reply takes ownership of the descriptors; the task maps them and closes them
	_sendReply(code, sFD, qFD);
};

static DarlingServer::Log systemConfigLog("sysconfig");

// raised once by the first accepted push. every waiter passes the count on when it wakes up,
// so the latch stays raised for later waiters too.
static dtape_semaphore_t* systemConfigLatch(dtape_task_t* kernelTask) {
	static std::once_flag once;
	static dtape_semaphore_t* latch = nullptr;
	std::call_once(once, [kernelTask]() {
		latch = dtape_semaphore_create(kernelTask, 0);
	});
	return latch;
};

void DarlingServer::Call::SetSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			int uid = -1;
			dtape_task_uidgid(process->_dtapeTask, -1, -1, &uid, nullptr);

			// the configuration comes from the root-owned `/Library/Preferences`, so only root may push it.
			// this is checked before the caller's memory is looked at.
			if (uid != 0) {
				code = -EPERM;
			} else if (_body.config_size != sizeof(dserver_system_config_t)) {
				code = -EINVAL;
			} else if (auto latch = systemConfigLatch(Process::kernelProcess()->_dtapeTask); !latch) {
				code = -ENOMEM;
			} else {
				dserver_system_config_t config;
				bool isFirst = false;

				if (!process->readMemory(_body.config, &config, sizeof(config), &code)) {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				} else {
					code = SystemConfig::sharedInstance().apply(config, isFirst);
				}

				if (code == 0) {
					systemConfigLog.info() << "Process " << process->id() << " (" << process->nsid() << ") set the system configuration" << systemConfigLog.endLog;
					if (isFirst) {
						dtape_semaphore_up(latch);
					}
				} else {
					systemConfigLog.warning() << "Rejected the system configuration from process " << process->id() << " (" << process->nsid() << "): " << code << systemConfigLog.endLog;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.config_size != sizeof(dserver_system_config_t)) {
				code = -EINVAL;
			} else {
				auto config = SystemConfig::sharedInstance().current();
				if (!process->writeMemory(_body.config, &config, sizeof(config), &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::WaitSystemConfig::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			if (SystemConfig::sharedInstance().current().generation == 0) {
				if (auto latch = systemConfigLatch(Process::kernelProcess()->_dtapeTask); !latch) {
					code = -ENOMEM;
				} else if (dtape_semaphore_down_simple(latch)) {
					// wake up the next waiter (or leave the latch raised for later ones)
					dtape_semaphore_up(latch);
				} else {
					code = -EINTR;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetPlatformIdentity::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			int uid = -1;
			dtape_task_uidgid(process->_dtapeTask, -1, -1, &uid, nullptr);

			// the identity comes from the root-owned `/Library/Preferences`, so only root may push it.
			// this is checked before the caller's memory is looked at.
			if (uid != 0) {
				code = -EPERM;
			} else if (_body.identity_size != sizeof(dserver_platform_identity_t)) {
				code = -EINVAL;
			} else {
				dserver_platform_identity_t identity;

				if (!process->readMemory(_body.identity, &identity, sizeof(identity), &code)) {
					// readMemory returns a positive error code, but we want a negative one
					code = -code;
				} else {
					code = PlatformIdentity::sharedInstance().apply(identity, [](const dserver_platform_identity_t& applied) {
						// `host_info()` reports the configured memory size, as `hw.memsize` does
						dtape_host_set_memory_size(applied.memory_size);
					});
				}

				if (code == 0) {
					systemConfigLog.info() << "Process " << process->id() << " (" << process->nsid() << ") set the platform identity" << systemConfigLog.endLog;
				} else {
					systemConfigLog.warning() << "Rejected the platform identity from process " << process->id() << " (" << process->nsid() << "): " << code << systemConfigLog.endLog;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetPlatformIdentity::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.identity_size != sizeof(dserver_platform_identity_t)) {
				code = -EINVAL;
			} else {
				auto identity = PlatformIdentity::sharedInstance().current();
				if (!process->writeMemory(_body.identity, &identity, sizeof(identity), &code)) {
					// writeMemory returns a positive error code, but we want a negative one
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::ForkWaitForChild::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			// the child inherits our task's special ports (e.g. the bootstrap port) when it
			// checks in, so the parent must not return from fork() before that. if a signal
			// interrupted the wait, have the caller wait again; the child's check-in will
			// still raise the semaphore.
			if (!process->waitForChildAfterFork()) {
				code = -EINTR;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::Sigprocess::processCall() {
	int code = 0;
	int newBSDSignal = 0;

	if (auto thread = _thread.lock()) {
		try {
			std::optional<dtape_exception_state_t> exceptionState;
			if (_body.has_exception_state) {
				exceptionState = dtape_exception_state_t { _body.exception_fault_address, _body.exception_trapno, _body.exception_err };
			}
			thread->processSignal(_body.bsd_signal_number, _body.linux_signal_number, _body.code, _body.signal_address, _header.architecture, _body.thread_state, _body.float_state, exceptionState);
			newBSDSignal = thread->pendingSignal();
		} catch (std::system_error e) {
			code = -e.code().value();
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, newBSDSignal);
};

void DarlingServer::Call::TaskIs64Bit::processCall() {
	int code = 0;
	bool is64Bit = false;

	if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.id)) {
		auto targetProcess = *maybeTargetProcess;
		is64Bit = targetProcess->is64Bit();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, is64Bit);
};

void DarlingServer::Call::InterruptEnter::processCall() {
	Thread::_handleInterruptEnterForCurrentThread(_body.transparent);

	_sendReply(0);
};

void DarlingServer::Call::InterruptExit::processCall() {
	auto thread = _thread.lock();

	dtape_thread_sigexc_exit(thread->_dtapeThread);

	_sendReply(0);

	std::deque<Message> savedReplies;
	{
		std::unique_lock lock(thread->_rwlock);

		// an interrupt exit without a matching enter has nothing to restore; std::stack::top() on an empty
		// stack is undefined behaviour
		if (thread->_interrupts.empty()) {
			static std::atomic<int> interrupt_imbalance_reported{0};
			if (interrupt_imbalance_reported.fetch_add(1) < 16) {
				callLog.error() << *thread << ": interrupt exit with no matching enter; nothing to restore"
				    << callLog.endLog;
			}
			return;
		}

		savedReplies = std::move(thread->_interrupts.top().savedReplies);

		thread->_interrupts.pop();
	}

	// not under `_rwlock`: a send can run a message's failure callback, which takes it
	for (auto& savedReply: savedReplies) {
		callLog.debug() << *thread << ": Going to send saved reply" << callLog.endLog;
		Server::sharedInstance().sendMessage(std::move(savedReply));
	}
};

void DarlingServer::Call::ConsoleOpen::processCall() {
	static Log consoleLog("console");

	int code = 0;
	int sockets[2] = { -1, -1 };

	// we don't really need bidirectional communication, so a pipe would suffice,
	// except that when you set O_NONBLOCK on one side of a pipe, it is set for both.

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) < 0) {
		int err = errno;
		callLog.warning() << __PRETTY_FUNCTION__ << ": socketpair failed with " << err << callLog.endLog;

		// just report EMFILE for the peer
		code = EMFILE;
	} else {
		// make our side non-blocking
		int flags = fcntl(sockets[0], F_GETFL);
		if (flags < 0) {
			code = -errno;
		} else {
			flags |= O_NONBLOCK;
			if (fcntl(sockets[0], F_SETFL, flags) < 0) {
				code = -errno;
			} else {
				// now monitor it
				auto fd = std::make_shared<FD>(sockets[0]);
				std::weak_ptr<Process> weakProcess;

				if (auto thread = _thread.lock()) {
					if (auto process = thread->process()) {
						weakProcess = process;
					}
				}

				Server::sharedInstance().addMonitor(std::make_shared<Monitor>(fd, Monitor::Event::Readable | Monitor::Event::HangUp, false, false, [fd, weakProcess](std::shared_ptr<Monitor> monitor, Monitor::Event events) {
					auto proc = weakProcess.lock();

					if (!proc || static_cast<uint64_t>(events & Monitor::Event::HangUp) != 0) {
						Server::sharedInstance().removeMonitor(monitor);
						return;
					}

					if (static_cast<uint64_t>(events & Monitor::Event::Readable) != 0) {
						std::stringstream data;
						while (true) {
							char buf[128];
							auto count = read(fd->fd(), buf, sizeof(buf) - 1);
							if (count <= 0) {
								break;
							}
							buf[count] = '\0';
							data << buf;
						}
						consoleLog.info() << *proc << ": " << data.rdbuf();
					}
				}));
			}
		}
	}

	if (code != 0) {
		if (sockets[0] >= 0) {
			close(sockets[0]);
			sockets[0] = -1;
		}
		if (sockets[1] >= 0) {
			close(sockets[1]);
			sockets[1] = -1;
		}
	}
	_sendReply(code, sockets[1]);
};

void DarlingServer::Call::SetDyldInfo::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dtape_task_set_dyld_info(process->_dtapeTask, _body.address, _body.length);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::StopAfterExec::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->setStartSuspended(true);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetTracer::processCall() {
	int code = 0;
	std::shared_ptr<Process> targetProcess = nullptr;
	std::shared_ptr<Process> tracerProcess = nullptr;

	if (_body.target == 0) {
		if (auto thread = _thread.lock()) {
			targetProcess = thread->process();
		}
	} else {
		if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.target)) {
			targetProcess = *maybeTargetProcess;
		}
	}

	if (targetProcess) {
		if (_body.tracer == 0) {
			// detach: the calling process stops being the tracer. Only the tracer itself may do this.
			if (_body.target == 0) {
				code = EPERM;
			} else if (auto thread = _thread.lock()) {
				if (!targetProcess->clearTracerProcess(thread->process())) {
					code = EPERM;
				}
			} else {
				code = -ESRCH;
			}
			_sendReply(code);
			return;
		} else {
			if (auto maybeTracerProcess = processRegistry().lookupEntryByNSID(_body.tracer)) {
				tracerProcess = *maybeTracerProcess;
			} else {
				// intentionally not negated because this is not an internal error;
				// this is a perfectly valid case
				code = ESRCH;
			}
		}

		if (code == 0 && tracerProcess) {
			code = _mediateAttach(targetProcess, tracerProcess);
		}

		if (code == 0) {
			if (!targetProcess->setTracerProcess(tracerProcess)) {
				// again, not negated because this isn't an internal error;
				// simply indicates there was already a tracer set for the target
				code = EPERM;
			}
		}
	} else {
		// ditto from before
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::TidForThread::processCall() {
	int code = 0;
	int32_t tid = 0;

	if (auto thread = Thread::threadForPort(_body.thread)) {
		tid = thread->nsid();
	} else {
		// might be user error (e.g. invalid port number or dead thread), so don't negate it
		code = ESRCH;
	}

	_sendReply(code, tid);
};

void DarlingServer::Call::PtraceSigexc::processCall() {
	int code = 0;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.target)) {
		auto process = *maybeProcess;

		code = _mediateTracing(process);
		if (code == 0) {
			dtape_task_set_sigexc_enabled(process->_dtapeTask, _body.enabled);
			dtape_task_try_resume(process->_dtapeTask);
		}
	} else {
		// not negated because this isn't an internal error
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::PtraceThupdate::processCall() {
	int code = 0;

	if (auto maybeThread = threadRegistry().lookupEntryByNSID(_body.target)) {
		auto thread = *maybeThread;
		auto process = thread->process();

		code = process ? _mediateTracing(process) : 0;
		if (code == 0) {
			thread->setPendingSignal(_body.signum);
		}
	} else {
		// not negated because this isn't an internal error
		code = ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::ThreadSuspended::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		thread->waitWhileUserSuspended(_header.architecture, _body.thread_state, _body.float_state);
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::S2CPerform::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		bool abandoned = false;

		{
			std::unique_lock lock(thread->_rwlock);
			if (thread->_s2cInterruptAbandoned > 0) {
				// the server stopped waiting for this interrupt; there is nothing to perform, so don't wait for anyone
				--thread->_s2cInterruptAbandoned;
				abandoned = true;
			} else {
				// from here on, a caller that stops waiting for the green light knows we're about to give it and will let us go
				thread->_s2cInterruptEntered = true;
			}
		}

		if (!abandoned) {
			dtape_semaphore_up(thread->_s2cInterruptEnterSemaphore);
			dtape_semaphore_down_simple(thread->_s2cInterruptExitSemaphore);
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetThreadName::processCall() {
	int code = 0;
	char name[64] = {};

	if (auto thread = _thread.lock()) {
		auto process = thread->process();
		if (!process) {
			code = -ESRCH;
		} else if (_body.name_length >= sizeof(name)) {
			code = -ENAMETOOLONG;
		} else if (_body.name_length > 0 && !process->readMemory((uintptr_t)_body.name, name, _body.name_length, &code)) {
			code = -code;
		} else {
			dtape_thread_set_user_name(thread->_dtapeThread, name);
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
}

void DarlingServer::Call::ProcThreadInfo::processCall() {
	int code = -ESRCH;
	dtape_thread_user_info_t info = {};

	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (process && target) {
		for (const auto& candidate : (*target)->threads()) {
			std::unique_ptr<dtape_thread_t, decltype(&dtape_thread_release)> dtapeThread(
				candidate->retainDuctTapeThread(), dtape_thread_release);
			if (dtapeThread && dtape_thread_user_info(dtapeThread.get(), _body.thread, _body.by_id, &info)) {
				code = 0;
				break;
			}
		}
		if (code == 0 && !process->writeMemory((uintptr_t)_body.name, info.name, sizeof(info.name), &code)) {
			code = -code;
		}
	}

	_sendReply(code, info.user_time, info.system_time, info.policy, info.run_state, info.current_priority, info.priority,
		info.max_priority);
}

void DarlingServer::Call::ProcListThreads::processCall() {
	int code = -ESRCH;
	std::vector<uint64_t> handles;

	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (process && target) {
		code = 0;
		for (const auto& candidate : (*target)->threads()) {
			if (handles.size() >= _body.capacity) {
				break;
			}
			std::unique_ptr<dtape_thread_t, decltype(&dtape_thread_release)> dtapeThread(
				candidate->retainDuctTapeThread(), dtape_thread_release);
			uintptr_t handle = dtapeThread ? dtape_thread_pthread_handle(dtapeThread.get()) : 0;
			if (handle != 0) {
				handles.push_back(handle);
			}
		}
		if (!handles.empty() && !process->writeMemory((uintptr_t)_body.handles, handles.data(), handles.size() * sizeof(uint64_t), &code)) {
			code = -code;
		}
	}

	_sendReply(code, handles.size());
}

void DarlingServer::Call::SetExecutablePath::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::string tmpstr;
			tmpstr.resize(_body.buffer_size);
			if (!process->readMemory((uintptr_t)_body.buffer, tmpstr.data(), _body.buffer_size, &code)) {
				code = -code;
			} else {
				process->setExecutablePath(tmpstr.c_str());
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
}

namespace {

	// The last known path of each file that has been given a file reference. References are shared
	// between processes, so this can't live in any one of them. The server only remembers these paths:
	// it never accesses them, and the process asking for a path checks that it still leads to the file.
	class FileRefPaths {
	public:
		void remember(uint64_t device, uint64_t inode, std::string path) {
			std::unique_lock lock(_mutex);
			const Key key(device, inode);
			auto found = _entries.find(key);

			if (found != _entries.end()) {
				_order.erase(found->second);
				_entries.erase(found);
			}

			_order.emplace_front(key, std::move(path));
			_entries.emplace(key, _order.begin());

			if (_entries.size() > maximumEntries) {
				_entries.erase(_order.back().first);
				_order.pop_back();
			}
		};

		bool lookup(uint64_t device, uint64_t inode, std::string& path) {
			std::unique_lock lock(_mutex);
			auto found = _entries.find(Key(device, inode));

			if (found == _entries.end()) {
				return false;
			}

			_order.splice(_order.begin(), _order, found->second);
			path = found->second->second;
			return true;
		};

	private:
		using Key = std::pair<uint64_t, uint64_t>;
		using Entry = std::pair<Key, std::string>;

		static constexpr size_t maximumEntries = 65536;

		std::mutex _mutex;
		std::list<Entry> _order; // most recently used first
		std::map<Key, std::list<Entry>::iterator> _entries;
	};

	FileRefPaths fileRefPaths;

};

void DarlingServer::Call::FileRefRegister::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			if (_body.path_length == 0) {
				code = -EINVAL;
			} else if (_body.path_length >= PATH_MAX) {
				code = -ENAMETOOLONG;
			} else {
				std::string path;
				path.resize(_body.path_length);

				if (!process->readMemory((uintptr_t)_body.path, path.data(), _body.path_length, &code)) {
					code = -code;
				} else {
					fileRefPaths.remember(_body.device, _body.inode, std::move(path));
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::FileRefPath::processCall() {
	int code = 0;
	uint64_t fullLength = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::string path;

			if (!fileRefPaths.lookup(_body.device, _body.inode, path)) {
				code = -ENOENT;
			} else {
				fullLength = path.length();

				if (path.length() >= _body.buffer_size) {
					code = -ENAMETOOLONG;
				} else if (!process->writeMemory((uintptr_t)_body.buffer, path.c_str(), path.length() + 1, &code)) {
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
};

void DarlingServer::Call::SetExecutableUuid::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::array<uint8_t, 16> uuid;
			if (!process->readMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &code)) {
				// readMemory returns a positive error code, but we want a negative one
				code = -code;
			} else {
				process->setExecutableUuid(uuid);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::GetExecutableUuid::processCall() {
	int code = 0;

	if (auto callingThread = _thread.lock()) {
		if (auto callingProcess = callingThread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto uuid = (*maybeTargetProcess)->executableUuid();
				if (!callingProcess->writeMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &code)) {
					code = -code;
				}
			} else {
				// not negated because this is an acceptable case (see GetExecutablePath).
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::SetProcessResponsibility::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH);
		return;
	}
	if (_body.pid <= 0 || _body.responsible_pid <= 0) {
		_sendReply(-EINVAL);
		return;
	}
	// The authenticated caller supplies its own identity as the responsible process.
	if (_body.responsible_pid != caller->nsid() || !caller->maySetProcessResponsibility()) {
		_sendReply(-EPERM);
		return;
	}
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target || (*target)->isDead()) {
		_sendReply(-ESRCH);
		return;
	}
	_sendReply((*target)->setResponsibleProcess(caller) ? 0 : -EPERM);
};

void DarlingServer::Call::GetProcessResponsibility::processCall() {
	auto thread = _thread.lock();
	if (!thread || !thread->process()) {
		_sendReply(-ESRCH, 0);
		return;
	}
	if (_body.pid <= 0) {
		_sendReply(-EINVAL, 0);
		return;
	}
	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target || (*target)->isDead()) {
		_sendReply(-ESRCH, 0);
		return;
	}
	_sendReply(0, (*target)->responsibleProcessID());
};

void DarlingServer::Call::SetExecutablePlatform::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH);
		return;
	}

	process->setExecutablePlatform(_body.platform);
	_sendReply(0);
};

void DarlingServer::Call::GetExecutablePlatform::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH);
		return;
	}

	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target) {
		_sendReply(-ESRCH);
		return;
	}

	uint32_t platform = (*target)->executablePlatform();
	int error;
	if (!caller->writeMemory((uintptr_t)_body.platform, &platform, sizeof(platform), &error)) {
		_sendReply(-error);
		return;
	}
	_sendReply(0);
};

void DarlingServer::Call::GetProcessUniqueIdentifiers::processCall() {
	auto thread = _thread.lock();
	auto caller = thread ? thread->process() : nullptr;
	if (!caller) {
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}

	auto target = processRegistry().lookupEntryByNSID(_body.pid);
	if (!target) {
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}

	auto& process = **target;
	std::shared_lock lock(process._rwlock);
	if (!process._dtapeTask) {
		lock.unlock();
		_sendReply(-ESRCH, 0, 0, 0);
		return;
	}
	uint64_t uniqueId, parentUniqueId;
	int32_t pidVersion;
	dtape_task_get_proc_identifiers(process._dtapeTask, &uniqueId, &parentUniqueId, &pidVersion);
	auto uuid = process._executableUuid;
	lock.unlock();

	int error;
	if (!caller->writeMemory((uintptr_t)_body.uuid, uuid.data(), uuid.size(), &error)) {
		_sendReply(-error, 0, 0, 0);
		return;
	}
	_sendReply(0, uniqueId, parentUniqueId, pidVersion);
}

void DarlingServer::Call::GetExecutablePath::processCall() {
	int code = 0;
	uint64_t fullLength;

	if (auto callingThread = _thread.lock()) {
		if (auto callingProcess = callingThread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto targetProcess = *maybeTargetProcess;
				auto path = targetProcess->executablePath();
				auto len = std::min(path.length() + 1, _body.buffer_size);
				if (!callingProcess->writeMemory((uintptr_t)_body.buffer, path.c_str(), len, &code)) {
					code = -code;
				}
				fullLength = path.length();
			} else {
				// not negated because this is an acceptable case.
				// e.g. the target process may have died before the call was processed.
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, fullLength);
}

void DarlingServer::Call::ProcessUidgid::processCall() {
	int code = 0;
	int uid = -1;
	int gid = -1;

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			if (auto maybeTargetProcess = processRegistry().lookupEntryByNSID(_body.pid)) {
				auto targetProcess = *maybeTargetProcess;
				// read-only (-1, -1): the guest credentials the target's audit token
				// carries, which is what XNU reports per process.
				dtape_task_uidgid(targetProcess->_dtapeTask, -1, -1, &uid, &gid);
			} else {
				// not negated: the target may have exited, as in GetExecutablePath
				code = ESRCH;
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, uid, gid);
}

void DarlingServer::Call::Groups::processCall() {
	int code = 0;
	std::vector<uint32_t> oldGroups;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			oldGroups = process->groups();

			if (_body.new_groups != 0 && _body.new_group_count > 0) {
				std::vector<uint32_t> newGroups;
				newGroups.resize(_body.new_group_count);

				if (!process->readMemory((uintptr_t)_body.new_groups, newGroups.data(), newGroups.size() * sizeof(uint32_t), &code)) {
					code = -code;
				} else {
					process->setGroups(newGroups);
				}
			}

			if (code == 0 && _body.old_groups != 0 && _body.old_group_space > 0) {
				auto len = std::min(oldGroups.size(), _body.old_group_space) * sizeof(uint32_t);
				if (!process->writeMemory((uintptr_t)_body.old_groups, oldGroups.data(), len, &code)) {
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, oldGroups.size());
};

// A debug list is written into a memory file, rewound and sent. It used to go into a fresh pipe before the reply that
// hands the reader its end, so a list longer than the pipe's buffer (64 KiB: a process with a few thousand ports)
// blocked the server's thread in write() for good.
static int debugListFile(int* fd) {
	*fd = memfd_create("dserver-debug-list", MFD_CLOEXEC);
	return *fd >= 0 ? 0 : -errno;
}

static void debugListRewind(int fd) {
	if (fd >= 0)
		lseek(fd, 0, SEEK_SET);
}

void DarlingServer::Call::DebugListProcesses::processCall() {
	int code = 0;
	auto processes = processRegistry().copyEntries();
	int fd = -1;

	code = debugListFile(&fd);
	if (code == 0) {
		for (const auto& process: processes) {
			dserver_debug_process_t debugProcess;
			debugProcess.pid = process->nsid();
			debugProcess.port_count = dtape_debug_task_port_count(process->_dtapeTask);
			write(fd, &debugProcess, sizeof(debugProcess));
		}
	}

	debugListRewind(fd);
	_sendReply(code, processes.size(), fd);
};

void DarlingServer::Call::DebugListPorts::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int fd = -1;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = debugListFile(&fd);
		if (code == 0) {
			portCount = dtape_debug_task_list_ports(process->_dtapeTask, [](void* context, const dtape_debug_port_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_port_t debugPort;

				debugPort.port_name = port->name;
				debugPort.rights = port->rights;
				debugPort.refs = port->refs;
				debugPort.messages = port->messages;

				write(writeFD, &debugPort, sizeof(debugPort));

				return true;
			}, &fd);
		}
	} else {
		code = -ESRCH;
	}

	debugListRewind(fd);
	_sendReply(code, portCount, fd);
};

void DarlingServer::Call::DebugListMembers::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int fd = -1;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = debugListFile(&fd);
		if (code == 0) {
			portCount = dtape_debug_portset_list_members(process->_dtapeTask, _body.portset, [](void* context, const dtape_debug_port_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_port_t debugPort;

				debugPort.port_name = port->name;
				debugPort.rights = port->rights;
				debugPort.refs = port->refs;
				debugPort.messages = port->messages;

				write(writeFD, &debugPort, sizeof(debugPort));

				return true;
			}, &fd);
		}
	} else {
		code = -ESRCH;
	}

	debugListRewind(fd);
	_sendReply(code, portCount, fd);
};

void DarlingServer::Call::DebugListMessages::processCall() {
	int code = 0;
	uint64_t portCount = 0;
	int fd = -1;

	if (auto maybeProcess = processRegistry().lookupEntryByNSID(_body.process)) {
		auto process = *maybeProcess;

		code = debugListFile(&fd);
		if (code == 0) {
			portCount = dtape_debug_port_list_messages(process->_dtapeTask, _body.port, [](void* context, const dtape_debug_message_t* port) {
				int& writeFD = *(int*)context;
				dserver_debug_message_t debugMessage;

				debugMessage.sender = port->sender;
				debugMessage.size = port->size;

				write(writeFD, &debugMessage, sizeof(debugMessage));

				return true;
			}, &fd);
		}
	} else {
		code = -ESRCH;
	}

	debugListRewind(fd);
	_sendReply(code, portCount, fd);
};

void DarlingServer::Call::HostPid::processCall() {
	int code = 0;
	int32_t hostPID = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			hostPID = process->id();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, hostPID);
};

void DarlingServer::Call::PidForHostPid::processCall() {
	int code = 0;
	int32_t pid = 0;

	if (_body.host_pid <= 0) {
		code = -ESRCH;
	} else if (auto maybeProcess = processRegistry().lookupEntryByID(_body.host_pid)) {
		pid = (*maybeProcess)->nsid();
	} else {
		code = -ESRCH;
	}

	_sendReply(code, pid);
};

DSERVER_CLASS_SOURCE_DEFS;

//
// code signing
//

static DarlingServer::Log codeSigningLog("codesign");

// where the trust store is in the prefix when `TrustStorePath` is not set
static constexpr const char* defaultTrustStorePath = "/private/var/db/darling/trustcache";

// the key that signs the trust store, in the Darling installation (outside the prefix's writable layer)
static std::string trustStorePublicKeyPath() {
	return DarlingServer::Config::libexecPath() + "/private/var/db/darling/trustcache.pub";
}

static bool trustStoreContains(const uint8_t* cdhash) {
	auto config = DarlingServer::SystemConfig::sharedInstance().current();
	std::string path = defaultTrustStorePath;
	std::string error;

	if (config.trust_store_path[0] != '\0') {
		path.assign(config.trust_store_path, strnlen(config.trust_store_path, sizeof(config.trust_store_path)));
	}

	bool found = DarlingServer::TrustStore::sharedInstance().contains(DarlingServer::Server::sharedInstance().prefix(), path, trustStorePublicKeyPath(), cdhash, error);

	if (!error.empty()) {
		codeSigningLog.warning() << "Cannot use the trust store " << path << ": " << error << codeSigningLog.endLog;
	}

	return found;
};

// looks up the process `pid` (0 for the caller); anyone may read the state of any process,
// only root may change that of another process
static int lookUpCodeSigningTarget(const std::shared_ptr<DarlingServer::Process>& caller, int32_t pid, bool modify, std::shared_ptr<DarlingServer::Process>& target) {
	if (pid == 0 || pid == caller->nsid()) {
		target = caller;
		return 0;
	}

	auto maybeTarget = DarlingServer::processRegistry().lookupEntryByNSID(pid);
	if (!maybeTarget) {
		return -ESRCH;
	}
	target = *maybeTarget;

	return (!modify || caller->guestUID() == 0) ? 0 : -EPERM;
};

int DarlingServer::Call::_mediateAttach(std::shared_ptr<Process> target, std::shared_ptr<Process> tracer) {
	using namespace CodeSigning;

	auto state = target->codeSigningState();
	if (state.code_signing_policy == dserver_code_signing_policy_off) {
		return 0;
	}

	bool isSelf = (tracer == target);
	std::shared_ptr<Process> caller;
	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	// only the tracer itself (attaching) or the target (asking to be traced) may set a tracer
	bool fromParty = caller && (caller == tracer || caller == target);

	auto csr = SystemConfig::sharedInstance().current().csr_active_config;
	bool allowed = fromParty && attachRule(isSelf, tracer->guestUID(), target->guestUID(), state, csr);
	auto verdict = applyPolicy(state.code_signing_policy, allowed);

	if (verdict == Verdict::Denied) {
		codeSigningLog.warning() << "Attaching " << *tracer << " to " << *target << " denied" << codeSigningLog.endLog;
		// not negated, like the other errors of this call; ptrace() reports EBUSY for a process that denied attachment
		return (state.darling_flags & DSERVER_CS_DENY_ATTACH) ? EBUSY : EPERM;
	} else if (verdict == Verdict::WouldDeny) {
		codeSigningLog.info() << "Attaching " << *tracer << " to " << *target << " would be denied under enforcement" << codeSigningLog.endLog;
	}

	return 0;
};

int DarlingServer::Call::_mediateTracing(std::shared_ptr<Process> target) {
	using namespace CodeSigning;

	auto state = target->codeSigningState();
	if (state.code_signing_policy == dserver_code_signing_policy_off) {
		return 0;
	}

	std::shared_ptr<Process> caller;
	if (auto thread = _thread.lock()) {
		caller = thread->process();
	}

	// only the process's tracer, or the process itself, may change how it is traced
	bool allowed = caller && (caller == target || caller == target->tracerProcess());
	auto verdict = applyPolicy(state.code_signing_policy, allowed);

	if (verdict == Verdict::Denied) {
		codeSigningLog.warning() << "Tracing request for " << *target << " from a process that is not its tracer denied" << codeSigningLog.endLog;
		// not negated, like the other errors of these calls
		return EPERM;
	} else if (verdict == Verdict::WouldDeny) {
		codeSigningLog.info() << "Tracing request for " << *target << " from a process that is not its tracer would be denied under enforcement" << codeSigningLog.endLog;
	}

	return 0;
};

void DarlingServer::Call::CsRegisterImage::processCall() {
	int code = 0;
	uint32_t flags = 0;

	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, 0);
		return;
	}
	if (!process->imageLaunchRequirement().second.empty()) {
		// An older loader cannot enforce a requirement. Stop it before it can enter the image.
		thread->sendSignal(SIGKILL);
		_sendReply(-EPERM, 0);
		return;
	}

	// read before anything is recorded; the descriptor stays ours (and is closed with the call).
	// pages and the CMS signature are only checked when the process's policy asks for it.
	auto policy = process->codeSigningState().code_signing_policy;
	// The image can be on a file system that a guest process serves (such as a mounted disk image), and that
	// process may need this server before it can answer, so the image is read beside the call loop. The call
	// (with the descriptor) is kept alive in case the guest thread goes away meanwhile.
	auto call = std::static_pointer_cast<CsRegisterImage>(thread->activeCall());
	process.reset();
	thread.reset();
	auto image = std::make_shared<CodeSigning::Image>();
	Thread::runBlocking([call = std::move(call), image, policy] {
		*image = CodeSigning::verifyImage(call->_body.image, call->_body.image_offset, CodeSigning::checksForPolicy(policy), trustStoreContains);
	});

	thread = _thread.lock();
	process = thread ? thread->process() : nullptr;
	if (!process) {
		code = -ESRCH;
	} else if (!process->registerCodeSigningImage(image)) {
		code = -EPERM;
	} else {
		flags = image->state.flags;
		if (image->state.status == dserver_cs_status_invalid && !image->error.empty()) {
			codeSigningLog.info() << *process << ": the image's signature is not valid: " << image->error << codeSigningLog.endLog;
		} else if (policy == dserver_code_signing_policy_warn && !image->error.empty()) {
			codeSigningLog.warning() << *process << ": the image's signature would not be valid under enforcement: " << image->error << codeSigningLog.endLog;
		}
	}

	_sendReply(code, flags);
};

void DarlingServer::Call::CsHasLaunchRequirement::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	_sendReply(process ? 0 : -ESRCH, process && !process->imageLaunchRequirement().second.empty());
}

void DarlingServer::Call::CsRegisterLaunchImage::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, 0);
		return;
	}
	auto [generation, bytes] = process->imageLaunchRequirement();
	if (bytes.empty()) {
		_sendReply(-EINVAL, 0);
		return;
	}

	// read beside the call loop, as in CsRegisterImage
	auto call = std::static_pointer_cast<CsRegisterLaunchImage>(thread->activeCall());
	process.reset();
	thread.reset();
	auto image = std::make_shared<CodeSigning::Image>();
	auto result = std::make_shared<int>(-EIO);
	Thread::runBlocking([call = std::move(call), image, result, requirement = std::move(bytes)] {
		*result = CodeSigning::verifyLaunchImage(call->_body.image, call->_body.image_offset,
			{requirement.data(), requirement.size()}, trustStoreContains, *image);
	});

	thread = _thread.lock();
	process = thread ? thread->process() : nullptr;
	int code = process ? *result : -ESRCH;
	if (process && code != 0) {
		codeSigningLog.info() << *process << ": the image is refused under its launch requirement: " <<
			(image->error.empty() ? "its signature does not satisfy the requirement" : image->error) << codeSigningLog.endLog;
	}
	if (code == 0 && !process->registerCodeSigningImage(image, generation)) {
		code = -EPERM;
	}
	_sendReply(code, code == 0 ? image->state.flags : 0);
}

void DarlingServer::Call::CsGetState::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if (_body.state_size != sizeof(dserver_cs_state_t)) {
				code = -EINVAL;
			} else if ((code = lookUpCodeSigningTarget(process, _body.pid, false, target)) == 0) {
				auto state = target->codeSigningState();
				if (!process->writeMemory(_body.state, &state, sizeof(state), &code)) {
					code = -code;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

// XNU's executable boothash binds the selected CodeDirectory to a boot session.
static int executableHashes(const dserver_cs_state_t& state, dserver_executable_hashes_t& hashes) {
	// Permissive signature reporting can mark an image valid before it has a CodeDirectory.
	if (state.status != dserver_cs_status_valid || state.hash_type == 0) {
		return -ENOENT;
	}

	// A darlingserver instance serves one boot of the prefix. Keep a random key
	// for its lifetime so that the same executable sees a stable value across execs.
	using BootKey = std::array<unsigned char, 32>;
	static const auto bootKey = []() -> std::optional<BootKey> {
		BootKey key;
		if (RAND_bytes(key.data(), key.size()) != 1) {
			return std::nullopt;
		}
		return key;
	}();

	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digestSize = 0;
	if (!bootKey || !HMAC(EVP_sha256(), bootKey->data(), bootKey->size(), state.cdhash, sizeof(state.cdhash),
	          digest, &digestSize) || digestSize < sizeof(hashes.boothash)) {
		return -EIO;
	}

	memcpy(hashes.cdhash, state.cdhash, sizeof(hashes.cdhash));
	memcpy(hashes.boothash, digest, sizeof(hashes.boothash));
	return 0;
};

void DarlingServer::Call::CsGetExecutableHashes::processCall() {
	int code = -ESRCH;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_executable_hashes_t hashes;
			code = executableHashes(process->codeSigningState(), hashes);
			if (code == 0 && !process->writeMemory(_body.hashes, &hashes, sizeof(hashes), &code)) {
				code = -code;
			}
		}
	}

	_sendReply(code);
};

static int copyCodeSigningEntitlements(const std::shared_ptr<DarlingServer::Process>& caller,
		const std::shared_ptr<const DarlingServer::CodeSigning::Image>& image,
		bool der, uintptr_t buffer, uint64_t size, uint64_t& length) {
	if (!image) {
		return 0;
	}

	const auto& blob = der ? image->derEntitlements : image->entitlements;
	length = blob.size();
	if (length > size) {
		return -ERANGE;
	}
	int code = 0;
	if (length > 0 && !caller->writeMemory(buffer, blob.data(), blob.size(), &code)) {
		return -code;
	}
	return 0;
};

void DarlingServer::Call::CsCopyEntitlements::processCall() {
	int code = 0;
	uint64_t length = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if ((code = lookUpCodeSigningTarget(process, _body.pid, false, target)) == 0) {
				code = copyCodeSigningEntitlements(process, target->codeSigningImage(), _body.der,
					_body.buffer, _body.buffer_size, length);
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, length);
};

void DarlingServer::Call::CsCopyEntitlementsByAudit::processCall() {
	int code = -ESRCH;
	uint64_t length = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;
			code = lookUpCodeSigningTarget(process, _body.pid, false, target);
			if (code == 0) {
				std::shared_ptr<const CodeSigning::Image> image;
				if (target->codeSigningImageForAuditVersion(_body.pidversion, image)) {
					code = copyCodeSigningEntitlements(process, image, _body.der,
						_body.buffer, _body.buffer_size, length);
				} else {
					code = -ESRCH;
				}
			}
		}
	}

	_sendReply(code, length);
};

void DarlingServer::Call::CsUpdateFlags::processCall() {
	int code = 0;
	uint32_t flags = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			std::shared_ptr<Process> target;

			if ((_body.set_flags & ~CodeSigning::settableFlags()) != 0 || (_body.clear_flags & ~CodeSigning::clearableFlags()) != 0) {
				code = -EINVAL;
			} else if ((code = lookUpCodeSigningTarget(process, _body.pid, true, target)) == 0) {
				if ((_body.clear_flags & CodeSigning::libraryValidationFlags()) != 0) {
					// a process can only turn its own library validation off
					auto image = target->codeSigningImage();
					if (target != process || !CodeSigning::clearLibraryValidationRule(target->codeSigningState().code_signing_policy, image ? *image : CodeSigning::Image())) {
						code = -EPERM;
					}
				}
				if (code == 0) {
					flags = target->updateCodeSigningFlags(_body.set_flags, _body.clear_flags);
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, flags);
};

void DarlingServer::Call::CsDenyAttach::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->denyAttach();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::CsMarkSandboxed::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			process->markSandboxed();
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

namespace {
	/**
	 * What CsVerifyImage read about an image under the `off` code signing policy, by the identity of the file.
	 *
	 * A loader asks about every library it loads, in every process, and the simulator's loader asks about each of the
	 * hundreds of libraries of its runtime once more in each process it starts; reading their signatures again each
	 * time costs about a millisecond per library. A file that is written to or replaced gets a new change time or a
	 * new inode, so its next query reads it again. The trust store can change meanwhile, so the answers it gave are
	 * kept and asked again; when one differs, the image is read again.
	 */
	class VerifiedImageCache {
	public:
		using CDHash = std::array<uint8_t, 20>;

		struct Key {
			dev_t device;
			ino_t inode;
			off_t size;
			int64_t modified;
			int64_t changed;
			uint64_t imageOffset;

			bool operator<(const Key& other) const {
				return std::tie(device, inode, size, modified, changed, imageOffset) <
					std::tie(other.device, other.inode, other.size, other.modified, other.changed, other.imageOffset);
			}
		};

		struct Entry {
			DarlingServer::CodeSigning::Image image;
			bool inSharedCache = false;
			std::vector<std::pair<CDHash, bool>> trustAnswers;
		};

		static std::optional<Key> keyFor(int fd, uint64_t imageOffset) {
			struct stat st;
			if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
				return std::nullopt;
			}
			return Key { st.st_dev, st.st_ino, st.st_size,
				static_cast<int64_t>(st.st_mtim.tv_sec) * 1000000000 + st.st_mtim.tv_nsec,
				static_cast<int64_t>(st.st_ctim.tv_sec) * 1000000000 + st.st_ctim.tv_nsec, imageOffset };
		}

		std::optional<Entry> find(const Key& key) {
			std::scoped_lock lock(_mutex);
			auto it = _entries.find(key);
			if (it == _entries.end()) {
				return std::nullopt;
			}
			return it->second;
		}

		void insert(const Key& key, Entry entry) {
			std::scoped_lock lock(_mutex);
			if (_entries.size() >= maxEntries) {
				// a cheap bound: forgetting everything costs one more read of each image still in use
				_entries.clear();
			}
			_entries.insert_or_assign(key, std::move(entry));
		}

	private:
		static constexpr size_t maxEntries = 8192;
		std::mutex _mutex;
		std::map<Key, Entry> _entries;
	};

	VerifiedImageCache& verifiedImageCache() {
		static VerifiedImageCache cache;
		return cache;
	}
}

void DarlingServer::Call::CsVerifyImage::processCall() {
	int code = 0;
	uint32_t status = dserver_cs_status_invalid;
	uint32_t flags = 0;
	uint64_t codeLimit = 0;
	uint32_t pageSizeLog2 = 0;
	bool libraryValidationOk = false;

	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, status, flags, codeLimit, pageSizeLog2, libraryValidationOk);
		return;
	}
	auto policy = process->codeSigningState().code_signing_policy;
	// read beside the call loop, as in CsRegisterImage
	auto call = std::static_pointer_cast<CsVerifyImage>(thread->activeCall());
	process.reset();
	thread.reset();
	auto library = std::make_shared<CodeSigning::Image>();
	auto inSharedCache = std::make_shared<bool>(false);
	Thread::runBlocking([call = std::move(call), library, inSharedCache, policy] {
		auto checks = CodeSigning::checksForPolicy(policy);
		std::optional<VerifiedImageCache::Key> key;
		if (checks == CodeSigning::Checks::Signature) {
			key = VerifiedImageCache::keyFor(call->_body.image, call->_body.image_offset);
		}
		if (key) {
			if (auto entry = verifiedImageCache().find(*key)) {
				bool trustUnchanged = std::all_of(entry->trustAnswers.begin(), entry->trustAnswers.end(), [](const auto& answer) {
					return trustStoreContains(answer.first.data()) == answer.second;
				});
				if (trustUnchanged) {
					*inSharedCache = entry->inSharedCache;
					*library = std::move(entry->image);
					return;
				}
			}
		}

		std::vector<std::pair<VerifiedImageCache::CDHash, bool>> trustAnswers;
		auto trusted = [&trustAnswers](const uint8_t* cdhash) {
			bool answer = trustStoreContains(cdhash);
			VerifiedImageCache::CDHash hash;
			memcpy(hash.data(), cdhash, hash.size());
			trustAnswers.emplace_back(hash, answer);
			return answer;
		};
		auto sharedCache = CodeSigning::verifySharedCache(call->_body.image, call->_body.image_offset, checks);
		*inSharedCache = sharedCache.has_value();
		*library = sharedCache ? std::move(*sharedCache) :
			CodeSigning::verifyImage(call->_body.image, call->_body.image_offset, checks, trusted);
		if (key) {
			verifiedImageCache().insert(*key, { *library, *inSharedCache, std::move(trustAnswers) });
		}
	});

	thread = _thread.lock();
	process = thread ? thread->process() : nullptr;
	if (process) {
		auto state = process->codeSigningState();
		bool enforced = state.code_signing_policy == dserver_code_signing_policy_enforce;
		auto mainImage = process->codeSigningImage();
		std::string error;

		status = library->state.status;
		flags = library->state.flags;
		codeLimit = library->state.code_limit;
		pageSizeLog2 = library->pageSizeLog2;
		// library validation only refuses anything under enforcement
		libraryValidationOk = !enforced || (!*inSharedCache &&
			CodeSigning::libraryValidationAllows(state, mainImage ? *mainImage : CodeSigning::Image(), *library, error));
	} else {
		code = -ESRCH;
	}

	_sendReply(code, status, flags, codeLimit, pageSizeLog2, libraryValidationOk);
};

void DarlingServer::Call::CsVerifySimulatorLoader::processCall() {
	uint64_t signedEnd = 0;
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH, signedEnd);
		return;
	}

	// read beside the call loop, as in CsRegisterImage
	auto call = std::static_pointer_cast<CsVerifySimulatorLoader>(thread->activeCall());
	process.reset();
	thread.reset();
	auto result = std::make_shared<std::pair<int, uint64_t>>(-EIO, 0);
	Thread::runBlocking([call = std::move(call), result] {
		result->first = CodeSigning::verifySimulatorLoader(call->_body.image, call->_body.image_offset,
			call->_body.signature_offset, call->_body.signature_size, result->second);
	});
	_sendReply(result->first, result->second);
}

void DarlingServer::Call::CsVerifyDyldCache::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	if (!process) {
		_sendReply(-ESRCH);
		return;
	}
	auto checks = CodeSigning::checksForPolicy(process->codeSigningState().code_signing_policy);
	process.reset();

	// Keep the request and its file descriptor alive if the guest thread
	// exits while the blocking worker is still reading the cache.
	auto call = std::static_pointer_cast<CsVerifyDyldCache>(thread->activeCall());
	thread.reset();
	auto result = std::make_shared<int>(-EIO);
	Thread::runBlocking([call = std::move(call), result, checks] {
		*result = CodeSigning::verifyDyldCache(call->_body.file, call->_body.signature_offset, call->_body.signature_size, checks);
	});
	_sendReply(*result);
}

//
// IOSurface service (see "IOSurface service" in rpc-supplement.h)
//

void DarlingServer::Call::IosurfaceRetain::processCall() {
	int code = 0;
	uint32_t surfaceID = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().retain(process->id(), _body.memory, _body.id_hint, _body.flags, _body.counter_offset, &surfaceID);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, surfaceID);
};

void DarlingServer::Call::IosurfaceRelease::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().release(process->id(), _body.surface_id);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::IosurfaceLookup::processCall() {
	int code = 0;
	int memory = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().lookup(process->id(), _body.surface_id, &memory);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	// the reply takes ownership of the new descriptor
	_sendReply(code, memory);
};

void DarlingServer::Call::IosurfacePublishGpuBuffer::processCall() {
	int code = 0;
	int published = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_iosurface_gpu_buffer_t info;
			if (_body.info_size != sizeof(info)) {
				code = -EINVAL;
			} else if (!process->readMemory(_body.info, &info, sizeof(info), &code)) {
				code = -code;
			} else {
				dserver_iosurface_gpu_buffer_t publishedInfo;
				code = IOSurfaceRegistry::sharedInstance().publishGPUBuffer(process->id(), _body.surface_id, _body.buffer, info, &published, &publishedInfo);
				if (code == 0 && !process->writeMemory(_body.info, &publishedInfo, sizeof(publishedInfo), &code)) {
					code = -code;
					close(published);
					published = -1;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, published);
};

void DarlingServer::Call::IosurfaceCopyGpuBuffer::processCall() {
	int code = 0;
	int buffer = -1;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			dserver_iosurface_gpu_buffer_t info;
			if (_body.info_size != sizeof(info)) {
				code = -EINVAL;
			} else {
				code = IOSurfaceRegistry::sharedInstance().copyGPUBuffer(process->id(), _body.surface_id, &buffer, &info);
				if (code == 0 && !process->writeMemory(_body.info, &info, sizeof(info), &code)) {
					code = -code;
					close(buffer);
					buffer = -1;
				}
			}
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, buffer);
};

void DarlingServer::Call::IosurfaceSetUsage::processCall() {
	int code = 0;

	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().setUsage(process->id(), _body.surface_id, _body.usage);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code);
};

void DarlingServer::Call::IosurfaceGetState::processCall() {
	int code = 0;
	IOSurfaceRegistry::State state {};

	if (auto thread = _thread.lock()) {
		if (thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().getState(_body.surface_id, &state);
		} else {
			code = -ESRCH;
		}
	} else {
		code = -ESRCH;
	}

	_sendReply(code, state.holders, state.memoryUsers, state.flags);
};

void DarlingServer::Call::IosurfaceCreatePort::processCall() {
	uint32_t portName = 0;
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			int exported = -1;
			code = IOSurfaceRegistry::sharedInstance().exportPort(process->id(), _body.surface_id, _body.memory, &exported);
			if (code == 0) {
				// The fileport owns the descriptor and the use, including failure paths.
				auto release = [](void* context) {
					IOSurfaceRegistry::sharedInstance().releasePort(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(context)));
				};
				switch (dtape_fileport_makeport_with_release(process->_dtapeTask, exported, &portName,
				    release, reinterpret_cast<void*>(static_cast<uintptr_t>(_body.surface_id)))) {
					case dtape_fileport_result_ok:
						break;
					case dtape_fileport_result_no_resources:
						code = -EAGAIN;
						break;
					case dtape_fileport_result_invalid_port:
						code = -EINVAL;
						break;
				}
			}
		}
	}

	_sendReply(code, portName);
};

void DarlingServer::Call::IosurfacePortUseCount::processCall() {
	uint32_t count = 0;
	int code = -ESRCH;
	if (auto thread = _thread.lock()) {
		if (auto process = thread->process()) {
			code = IOSurfaceRegistry::sharedInstance().portUseCount(process->id(), _body.surface_id, &count);
		}
	}
	_sendReply(code, count);
};

void DarlingServer::Call::NecpOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = Necp::openClients(_body.flags, client);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::NecpClientAction::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int64_t result = 0;
	int status = -ESRCH;
	if (process) {
		try {
			status = Necp::clientAction(*process, _body.socket, _body.action, _body.client_id,
				_body.client_id_length, _body.buffer, _body.buffer_size, result);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, result);
}

void DarlingServer::Call::NecpSessionOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = Necp::openSession(_body.flags, client);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::NecpSessionAction::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = -ESRCH;
	if (process) {
		try {
			status = Necp::sessionAction(*process, _body.socket, _body.action, _body.input,
				_body.input_length, _body.output, _body.output_length);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status);
}

void DarlingServer::Call::KernelControlOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = KernelControl::openSocket(client);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::RouteSocketOpen::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	FD client;
	int status = -ESRCH;
	if (process) {
		try {
			status = RouteSocket::openSocket(client, process->nsid());
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, client.extract());
}

void DarlingServer::Call::RouteSocketSync::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = process ? RouteSocket::sync(_body.socket) : -ESRCH;
	_sendReply(status);
}

void DarlingServer::Call::KernelControlAttachNetsrc::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = process ? KernelControl::attachNetSource(_body.socket) : -ESRCH;
	_sendReply(status);
}

void DarlingServer::Call::KernelControlQuery::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	uint32_t unit = 0;
	int status = process ? KernelControl::querySocket(_body.socket, unit) : -ESRCH;
	_sendReply(status, unit);
}

void DarlingServer::Call::KernelControlSetChannel::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	int status = -ESRCH;
	if (process) {
		try {
			status = _body.enabled
				? KernelControl::enableChannel(_body.socket, process->procDirectory(), process->eternalID())
				: KernelControl::disableChannel(_body.socket);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		} catch (const std::system_error& error) {
			status = -error.code().value();
		}
	}
	_sendReply(status);
}

void DarlingServer::Call::KernelControlChannelId::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	KernelControl::ChannelID id = {};
	uint64_t first = 0;
	uint64_t second = 0;
	int status = process ? KernelControl::getChannelID(_body.socket, id) : -ESRCH;
	if (status == 0) {
		memcpy(&first, id.data(), sizeof first);
		memcpy(&second, id.data() + sizeof first, sizeof second);
	}
	_sendReply(status, first, second);
}

void DarlingServer::Call::SkywalkOpenChannel::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	KernelControl::ChannelID id;
	memcpy(id.data(), &_body.id_first, sizeof _body.id_first);
	memcpy(id.data() + sizeof _body.id_first, &_body.id_second, sizeof _body.id_second);
	FD channel;
	int status = -ESRCH;
	if (process) {
		// The UTUN kernel pipe has a single client port.
		if (_body.port != 0) {
			_sendReply(-EINVAL, -1);
			return;
		}
		try {
			status = KernelControl::openChannel(id, process->eternalID(), channel);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		} catch (const std::system_error& error) {
			status = -error.code().value();
		}
	}
	_sendReply(status, channel.extract());
}

void DarlingServer::Call::KernelControlAttachUtun::processCall() {
	auto thread = _thread.lock();
	auto process = thread ? thread->process() : nullptr;
	uint32_t unit = 0;
	int status = -ESRCH;
	if (process) {
		FD tunnel(_body.tunnel);
		_body.tunnel = -1;
		try {
			status = KernelControl::attachUtun(_body.socket, std::move(tunnel), unit);
		} catch (const std::bad_alloc&) {
			status = -ENOMEM;
		}
	}
	_sendReply(status, unit);
}
