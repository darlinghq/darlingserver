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

#include "darlingserver/registry.hpp"
#include <algorithm>
#include <darlingserver/rpc-ring-lane.hpp>
#include <darlingserver/thread.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/server.hpp>
#include <darlingserver/logging.hpp>
#include <filesystem>
#include <functional>
#include <fstream>
#include <sstream>
#include <cstring>
#include <cstdlib>
#include <exception>
#include <unistd.h>

#include <sys/mman.h>
#include <signal.h>

#include <darlingserver/duct-tape.h>
#include <atomic>

#include <sys/syscall.h>

#if DSERVER_ASAN
	#include <sanitizer/asan_interface.h>
#endif

#include <rtsig.h>

#include <assert.h>

#include <limits>
#include <array>
#include <utility>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#if defined(__ANDROID__) || defined(__BIONIC__)
extern "C" {
int darling_libucontext_getcontext(ucontext_t*) __asm__("libucontext_getcontext");
int darling_libucontext_setcontext(const ucontext_t*) __asm__("libucontext_setcontext");
int darling_libucontext_swapcontext(ucontext_t*, const ucontext_t*) __asm__("libucontext_swapcontext");
void darling_libucontext_makecontext(ucontext_t*, void (*)(), int, ...) __asm__("libucontext_makecontext");
}
#define getcontext(u) darling_libucontext_getcontext(u)
#if defined(__aarch64__)
static inline void darling_dserver_makecontext_arm64(ucontext_t* ucp, void (*func)(), ...) {
	uintptr_t* sp = (uintptr_t*)((uintptr_t)ucp->uc_stack.ss_sp + ucp->uc_stack.ss_size);
	sp = (uintptr_t*)((uintptr_t)sp & -16L);
	ucp->uc_mcontext.sp = (uintptr_t)sp;
	ucp->uc_mcontext.pc = (uintptr_t)func;
	ucp->uc_mcontext.regs[0] = 0;
	ucp->uc_mcontext.regs[19] = (uintptr_t)ucp->uc_link;
	ucp->uc_mcontext.regs[29] = 0;
	ucp->uc_mcontext.regs[30] = 0;
}
#define makecontext(u, fn, ...) darling_dserver_makecontext_arm64(u, (void(*)())fn, __VA_ARGS__)
#else
#define makecontext(u, fn, ...) darling_libucontext_makecontext(u, (void(*)())fn, __VA_ARGS__)
#endif
#define setcontext(u) darling_libucontext_setcontext(u)
#define swapcontext(ou, nu) darling_libucontext_swapcontext(ou, nu)
#endif
#include <vector>
#if defined(__aarch64__)
#include <sys/uio.h>
#include <elf.h>
#endif

// 64KiB should be enough for us
#define THREAD_STACK_SIZE (64 * 1024ULL)
#define USE_THREAD_GUARD_PAGES 1
#define IDLE_THREAD_STACK_COUNT 8

static thread_local std::shared_ptr<DarlingServer::Thread> currentThreadVar = nullptr;
static thread_local bool returningToThreadTop = false;

/**
 * Our microthreads use cooperative multitasking, so we don't really use interrupts per-se.
 * Rather, this is an indication to our cooperative scheduler that the microthread is doing something and
 * expects to continue to have control of the executing thread. If it calls a function/method that
 * would cause it to relinquish control of the thread, this should be considered an error.
 *
 * This is primarily of use for debugging duct-tape code and ensuring certain assumptions made in the duct-tape code hold true.
 */
static thread_local uint64_t interruptDisableCount = 0;

static DarlingServer::Log threadLog("thread");

DarlingServer::StackPool DarlingServer::Thread::stackPool(IDLE_THREAD_STACK_COUNT, THREAD_STACK_SIZE, USE_THREAD_GUARD_PAGES);

// The difference between a guest thread's ID in our PID namespace and its ID in the guest's namespace, as seen for the
// last thread we registered. The kernel gives a new thread its IDs in all namespaces at once, and hands IDs out in
// increasing order in each of them; our namespace sees every guest allocation (and others), so a new thread's ID here is
// normally at or a little above its guest ID plus this offset.
static std::atomic<pid_t> lastThreadIDOffset{0};

// Returns the innermost NSpid entry of a /proc/<pid>/task/<tid>/status file: -1 if the file cannot be read
// (e.g. there is no such thread) or has no NSpid line, -2 if its NSpid line cannot be parsed.
static pid_t readInnermostNSpid(const std::string& statusPath) {
	std::ifstream statusFile(statusPath);
	if (!statusFile) {
		return -1;
	}

	std::string line;
	while (std::getline(statusFile, line)) {
		if (line.compare(0, sizeof("NSpid") - 1, "NSpid") != 0) {
			continue;
		}
		auto pos = line.find_last_of('\t');
		if (pos == line.npos || pos + 1 >= line.size()) {
			return -2;
		}
		try {
			return std::stoi(line.substr(pos + 1));
		} catch (const std::exception&) {
			return -2;
		}
	}

	return -1;
};

// How many IDs, starting at the predicted one, the probe below tries.
#define THREAD_ID_PROBE_WINDOW 32

// Looks for the thread of process `pid` whose ID in the innermost PID namespace is `nsid` among the
// THREAD_ID_PROBE_WINDOW IDs starting at `nsid + offset`, without listing the process' threads.
// Threads for which `isRegistered` returns true are skipped. Returns the thread's ID in our namespace, or -1.
static pid_t probeThreadByNSID(pid_t pid, pid_t nsid, pid_t offset, const std::function<bool(pid_t)>& isRegistered) {
	const std::string taskDirectory = "/proc/" + std::to_string(pid) + "/task/";
	for (pid_t step = 0; step < THREAD_ID_PROBE_WINDOW; ++step) {
		const pid_t candidate = nsid + offset + step;
		if (candidate <= 0) {
			continue;
		}
		// a task directory only holds the threads of that process, so a match is the thread we want
		if (readInnermostNSpid(taskDirectory + std::to_string(candidate) + "/status") != nsid) {
			continue;
		}
		if (isRegistered(candidate)) {
			continue;
		}
		return candidate;
	}
	return -1;
};

// Looks for the same thread as the probe above among all threads of the process, leaving out the IDs that
// the probe has already tried with the same `offset`. Returns the thread's ID in our namespace, or -1.
static pid_t scanThreadByNSID(pid_t pid, pid_t nsid, pid_t offset, const std::function<bool(pid_t)>& isRegistered) {
	const pid_t probed = nsid + offset;
	for (const auto& entry: std::filesystem::directory_iterator("/proc/" + std::to_string(pid) + "/task")) {
		pid_t candidate = 0;
		try {
			candidate = std::stoi(entry.path().filename().string());
		} catch (const std::exception&) {
			continue;
		}
		if (candidate - probed >= 0 && candidate - probed < THREAD_ID_PROBE_WINDOW) {
			continue;
		}
		// a thread that is already registered is not the one being created; skipping it avoids
		// reading the status file of every thread
		if (isRegistered(candidate)) {
			continue;
		}

		pid_t id = readInnermostNSpid((entry.path() / "status").string());
		if (id == -2) {
			throw std::runtime_error("Failed to parse thread ID");
		}
		if (id == nsid) {
			return candidate;
		}
	}
	return -1;
};

// Finds which of the given threads (all in the same process) owns the stack containing `stackHint`:
// the one whose stack pointer is nearest below it. Each thread is briefly ptrace-attached to read
// its registers and is always detached again. Returns -1 if no thread matches.
//
// If no readable thread matches but exactly one thread's registers could not be read, that thread
// is returned and `guessed` is set: it is the only thread that can still be the one we want.
// With two or more unreadable threads there is no way to tell them apart, so none is chosen.
static pid_t findThreadByStackHint(const std::vector<pid_t>& ids, void* stackHint, bool& guessed) {
	pid_t chosenId = -1;
	intptr_t nearest = std::numeric_limits<intptr_t>::max();
	pid_t unreadableId = -1;
	size_t unreadableCount = 0;

	guessed = false;

	for (auto id : ids) {
		if (ptrace(PTRACE_ATTACH, id, 0, 0) == -1) {
			continue;
		}

		int status;
		int waitStatus;
		do {
			waitStatus = waitpid(id, &status, 0);
		} while (waitStatus == -1 && errno == EINTR);

		if (waitStatus < 0) {
			continue;
		}

		// the thread exited before it stopped; it is gone and no longer traced
		if (WIFEXITED(status) || WIFSIGNALED(status)) {
			continue;
		}

		uintptr_t stackPointer = 0;
		bool gotStackPointer = false;
#ifdef __x86_64__
		struct user_regs_struct regs;
		if (ptrace(PTRACE_GETREGS, id, 0, &regs) != -1) {
			stackPointer = regs.rsp;
			gotStackPointer = true;
		}
#elif defined(__aarch64__)
		struct user_regs_struct regs;
		struct iovec iov = { &regs, sizeof(regs) };
		if (ptrace(PTRACE_GETREGSET, id, (void*)NT_PRSTATUS, &iov) != -1) {
			stackPointer = regs.sp;
			gotStackPointer = true;
		}
#else
	#error Unsupported architecture
#endif

		if (gotStackPointer) {
			intptr_t stackDiff = (intptr_t)stackHint - (intptr_t)stackPointer;
			if (stackDiff >= 0 && stackDiff < nearest) {
				chosenId = id;
				nearest = stackDiff;
			}
		}
		else {
			// e.g. a thread that has not reached its ptrace stop yet; it is still detached below
			unreadableId = id;
			++unreadableCount;
		}

		// this is critical: we're tracing a process but cannot detach from it, and it'll not run normally.
		if (ptrace(PTRACE_DETACH, id, 0, 0) == -1) {
			throw std::system_error(errno, std::generic_category(), "Failed to detach from process.");
		}
	}

	if (chosenId == -1 && unreadableCount == 1) {
		chosenId = unreadableId;
		guessed = true;
	}

	return chosenId;
};

DarlingServer::Thread::Thread(std::shared_ptr<Process> process, NSID nsid, void* stackHint):
	_nstid(nsid),
	_process(process)
{
	_tid = -1;

	// first try the IDs where the thread most likely is, which costs the same however many threads the process has;
	// then look through all of them
	auto& scanRegistry = threadRegistry();
	auto isRegistered = [&scanRegistry](pid_t id) {
		return scanRegistry.lookupEntryByID(id).has_value();
	};
	const pid_t offset = lastThreadIDOffset.load(std::memory_order_relaxed);
	_tid = probeThreadByNSID(process->id(), _nstid, offset, isRegistered);
	if (_tid == -1) {
		_tid = scanThreadByNSID(process->id(), _nstid, offset, isRegistered);
	}

	// if we can't determine the thread id from procfs, try some other more costly methods.
	if (_tid == -1) {
		std::vector<pid_t> ids;
		auto& registry = threadRegistry();
		for (const auto& entry: std::filesystem::directory_iterator("/proc/" + std::to_string(process->id()) + "/task")) {
			pid_t currentId = std::stoi(entry.path().filename().string());
			// Skip threads that are already registered, as we're sure they're not the ones we want.
			if (registry.lookupEntryByID(currentId).has_value()) {
				continue;
			}
			ids.push_back(currentId);
		}

		// we're sure this is the thread we want as this is the only unregistered thread.
		if (ids.size() == 1) {
			_tid = ids[0];
		} else if (stackHint != nullptr) {
			bool guessed;
			_tid = findThreadByStackHint(ids, stackHint, guessed);
			if (guessed) {
				threadLog.debug() << "Stack hint matched no readable thread; using thread " << _tid << ", the only one whose registers could not be read" << threadLog.endLog;
			}
		}
	}

	if (_tid == -1) {
		throw std::system_error(ESRCH, std::generic_category(), "Failed to find thread ID within darlingserver's namespace");
	}

	lastThreadIDOffset.store(_tid - static_cast<pid_t>(_nstid), std::memory_order_relaxed);

	{
		// a worker that destroys the last thread of the process retires the process, and that releases the task. it
		// marks the process dead under this lock first, so the task stays until we have our reference on it
		std::shared_lock processLock(process->_rwlock);
		if (process->_dead) {
			throw std::system_error(ESRCH, std::generic_category(), "The process of the new thread has died");
		}

		// NOTE: it's okay to use raw `this` without a shared pointer because the duct-taped thread will always live for less time than this Thread instance
		_dtapeThread = dtape_thread_create(process->_dtapeTask, _nstid, this);
		_s2cPerformSempahore = dtape_semaphore_create(process->_dtapeTask, 1);
		_s2cReplySempahore = dtape_semaphore_create(process->_dtapeTask, 0);
		_s2cInterruptEnterSemaphore = dtape_semaphore_create(process->_dtapeTask, 0);
		_s2cInterruptExitSemaphore = dtape_semaphore_create(process->_dtapeTask, 0);
	}
	// a new thread starts with the task-wide debug state, as on XNU (machine_thread_inherit_taskwide)
	dtape_thread_inherit_debug_state(_dtapeThread);

	threadLog.info() << "New thread created with ID " << _tid << " and NSID " << _nstid << " for process with ID " << (process ? process->id() : -1) << " and NSID " << (process ? process->nsid() : -1);
};

DarlingServer::Thread::Thread(KernelThreadConstructorTag tag):
	_tid(-1),
	_process(Process::kernelProcess())
{
	static uint64_t kernelThreadIDCounter = DTAPE_KERNEL_THREAD_ID_THRESHOLD;
	static std::mutex kernelThreadIDCounterLock;

	std::unique_lock idLock(kernelThreadIDCounterLock);
	_nstid = kernelThreadIDCounter++;
	if (kernelThreadIDCounter == 0) {
		kernelThreadIDCounter = DTAPE_KERNEL_THREAD_ID_THRESHOLD;
	}
	idLock.unlock();

	_dtapeThread = dtape_thread_create(Process::kernelProcess()->_dtapeTask, _nstid, this);
};

void DarlingServer::Thread::registerWithProcess() {
	std::unique_lock lock(_process->_rwlock);
	_process->_threads[_nstid] = shared_from_this();
};

DarlingServer::Thread::~Thread() noexcept(false) {
	threadLog.info() << *this << ": thread being destroyed" << threadLog.endLog;

	if (_stack.isValid()) {
		stackPool.free(_stack);
	}

	if (!_process) {
		return;
	}

	std::unique_lock lock(_process->_rwlock);
	auto it = _process->_threads.find(_nstid);
	if (it == _process->_threads.end()) {
		// kernelAsync() runners are not registered with the kernel process; a temporary one ends like this
		if (_process == Process::kernelProcess()) {
			return;
		}
		throw std::runtime_error("Thread was not registered with Process");
	}
	_process->_threads.erase(it);

	if (_process->_threads.empty()) {
		// if this was the last thread in the process, it has died, so unregister it.
		// this should already be handled by the process' pidfd monitor, but just in case, we also handle it here.
		lock.unlock();
		_process->notifyDead();
	}
};

DarlingServer::Thread::ID DarlingServer::Thread::id() const {
	return _tid;
};

DarlingServer::Thread::NSID DarlingServer::Thread::nsid() const {
	return _nstid;
};

DarlingServer::EternalID DarlingServer::Thread::eternalID() const {
	return _eid;
};

void DarlingServer::Thread::_setEternalID(EternalID eid) {
	_eid = eid;
};

std::shared_ptr<DarlingServer::Process> DarlingServer::Thread::process() const {
	return _process;
};

std::shared_ptr<DarlingServer::Call> DarlingServer::Thread::pendingCall() const {
	std::shared_lock lock(_rwlock);
	return _pendingCall;
};

void DarlingServer::Thread::setPendingCall(std::shared_ptr<Call> newPendingCall) {
	std::unique_lock lock(_rwlock);
	if (newPendingCall && _pendingCall) {
		if (newPendingCall->number() == Call::Number::InterruptEnter) {
			// InterruptEnter calls can occur after we receive a call but before we start processing it,
			// so we need to handle this case gracefully. we do so by saving the interrupt and scheduling
			// it to be processed once the pending call becomes active and suspends or exits.
			_pendingInterrupts.push(newPendingCall);
			return;
		} else {
			throw std::runtime_error("Thread's pending call overwritten while active");
		}
	}
	_pendingCall = newPendingCall;
};

bool DarlingServer::Thread::attachRpcRingLane(const std::shared_ptr<RpcRingLane>& lane) {
	std::unique_lock lock(_rwlock);
	if (_dead || _rpcRingLane) {
		return false;
	}
	_rpcRingLane = lane;
	return true;
}

bool DarlingServer::Thread::armRingCall(const std::shared_ptr<Call>& call, const std::shared_ptr<RpcRingLane>& lane) {
	std::unique_lock lock(_rwlock);
	if (_dead || _rpcRingLane != lane || _activeCall || _pendingCall || _interruptedForSignal || _deferReplyForS2C) {
		return false;
	}
	_pendingCall = call;
	return true;
}

void DarlingServer::Thread::dropRpcRingLane(const RpcRingLane* expected) {
	std::shared_ptr<RpcRingLane> lane;
	{
		std::unique_lock lock(_rwlock);
		if (expected && _rpcRingLane.get() != expected) {
			return;
		}
		lane = std::move(_rpcRingLane);
	}
	if (lane) {
		lane->shutDown();
	}
}

std::shared_ptr<DarlingServer::Call> DarlingServer::Thread::activeCall() const {
	std::shared_lock lock(_rwlock);
	return _activeCall;
};

void DarlingServer::Thread::makePendingCallActive() {
	std::unique_lock lock(_rwlock);
	_activeCall = _pendingCall;
	_activeCallSinceNs = Server::monotonicNs();
	_pendingCall = nullptr;
	// Darwin's BSD syscall dispatch gives every call a fresh `int32_t retval = 0`, and a trap body may leave it
	// untouched when there is nothing to report (ulock_wake with ULF_NO_ERRNO does). Reset it for every call so
	// the guest never sees the previous call's value.
	_bsdReturnValue = 0;
};

void DarlingServer::Thread::_deactivateCallLocked(std::shared_ptr<Call> expectedCall) {
	if ((_interruptedForSignal ? _interrupts.top().interruptedCall : _activeCall).get() != expectedCall.get()) {
		throw std::runtime_error("Upon deactivating the active call found active/interrupted call != expected call");
	}
	(_interruptedForSignal ? _interrupts.top().interruptedCall : _activeCall) = nullptr;
};

void DarlingServer::Thread::deactivateCall(std::shared_ptr<Call> expectedCall) {
	std::unique_lock lock(_rwlock);
	_deactivateCallLocked(expectedCall);
};

DarlingServer::Address DarlingServer::Thread::address() const {
	std::shared_lock lock(_rwlock);
	return _address;
};

void DarlingServer::Thread::setAddress(Address address) {
	std::unique_lock lock(_rwlock);
	_address = address;
};

void DarlingServer::Thread::setThreadHandles(uintptr_t pthreadHandle, uintptr_t dispatchQueueAddress, uintptr_t cancelMarkedAddress) {
	dtape_thread_set_handles(_dtapeThread, pthreadHandle, dispatchQueueAddress);

	std::unique_lock lock(_rwlock);
	_cancelMarkedAddress = cancelMarkedAddress;
};

int DarlingServer::Thread::pthreadCanceled(int action) {
	return -dtape_thread_pthread_canceled(_dtapeThread, action);
};

bool DarlingServer::Thread::pthreadTestcancel() {
	return dtape_thread_pthread_testcancel(_dtapeThread);
};

void DarlingServer::Thread::pthreadMarkcancel(bool interruptUser) {
	dtape_thread_t* dtapeThread = nullptr;
	bool interrupt = false;

	{
		std::shared_lock lock(_rwlock);
		if (_dead || !_dtapeThread) {
			return;
		}
		// the duct-taped thread is released asynchronously once we're dead,
		// so keep it alive while we use it outside the lock
		dtapeThread = _dtapeThread;
		dtape_thread_retain(dtapeThread);
	}

	bool marked = dtape_thread_pthread_markcancel(dtapeThread, &interrupt);
	dtape_thread_release(dtapeThread);

	if (!marked) {
		return;
	}

	bool waiting = false;

	{
		// a thread checks out (which marks it dead) before it unmaps its stack, and with it its TSD.
		// holding the lock across the accesses keeps it from dying in between, so we never touch freed memory.
		std::shared_lock lock(_rwlock);
		if (_dead) {
			return;
		}
		uintptr_t address = _cancelMarkedAddress;
		auto proc = process();

		// the TSD slot is pointer-sized (4 bytes for i386 processes, 8 bytes otherwise), and the thread zeroes it
		// when it registers it. its first byte is ours: setting it to 1 lets the thread know that it has to ask us
		// at cancellation points (the slot then reads as nonzero in either width). its second byte belongs to
		// the thread, which sets it while it waits at a cancellation point in user space (e.g. in a ulock wait).
		if (address != 0) {
			uint8_t flag = 1;
			if (!proc || !proc->writeMemory(address, &flag, sizeof(flag))) {
				threadLog.warning() << *this << ": failed to set the cancel flag" << threadLog.endLog;
			} else if (interrupt && interruptUser) {
				// the thread sets its byte before it checks ours, and we check its byte after we set ours,
				// so either it sees our flag before it waits, or we see that it waits (or both)
				std::atomic_thread_fence(std::memory_order_seq_cst);

				uint8_t threadWaiting = 0;
				if (proc->readMemory(address + 1, &threadWaiting, sizeof(threadWaiting))) {
					waiting = threadWaiting != 0;
				}
			}
		}
	}

	// in xnu, a ulock wait is an abort-safe kernel wait that thread_abort_safely() ends with EINTR.
	// here, it is a futex wait in the thread itself, out of reach of the duct-taped thread_abort_safely().
	// interrupt it with the signal that thread_hold() uses: with no suspension pending, its handler only tells us
	// about the interruption, and libsystem_kernel makes the cancelable wait return EINTR.
	if (waiting) {
		try {
			sendSignal(LINUX_SIGRTMIN);
		} catch (const std::system_error& e) {
			// the thread has exited in the meantime
			threadLog.debug() << *this << ": failed to interrupt the thread for cancellation: " << e.code() << threadLog.endLog;
		}
	}
};

bool DarlingServer::Thread::waitingForReply() const {
	std::shared_lock lock(_rwlock);
	return !!_activeCall;
};

/*
 * IMPORTANT
 * ===
 *
 * The way that microthread handling/switching is done here is... not pretty, to say the least.
 * The problem is that, in order to use XNU's Mach IPC code, we need a way to interrupt execution of a "thread" and then resume from the same point.
 * Actual threads are too heavyweight, so instead we use our own form of microthreads with cooperative multitasking.
 * Using actual threads for each managed thread would be much simpler and far less hacky, but far more resource-intensive.
 */

static const auto microthreadLog = DarlingServer::Log("microthread");

// a call of this thread's threw: nothing above the call would catch it, and std::terminate would end the server (and
// with it every process). The call's process is ended instead, and said in the log. The reply can't be made up: each
// call's has its own shape, and one may already have been sent.
static void callThrew(DarlingServer::Thread* self, const char* what) {
	auto process = self->process();
	threadLog.error() << *self << ": a call threw (" << what << "); its process is ended, not the server" << threadLog.endLog;
	if (process && process != DarlingServer::Process::kernelProcess()) {
		kill(process->id(), SIGKILL);
	}
};

// this runs in the context of the microthread (i.e. with the microthread's stack active)
void DarlingServer::Thread::microthreadWorker() {
	// The microthread can move to another host while processing a call. Its
	// identity and return context belong to Thread, not to the host's TLS.
	Thread* self = currentThread().get();
#if DSERVER_ASAN
	__sanitizer_finish_switch_fiber(self->_asanOldFakeStack, &self->_asanOldStackBottom, &self->_asanOldStackSize);
	self->_asanOldFakeStack = nullptr;
#endif

	self->_currentContinuation = nullptr;
	self->makePendingCallActive();
	try {
		self->_activeCall->processCall();
	} catch (const std::exception& e) {
		callThrew(self, e.what());
	} catch (...) {
		callThrew(self, "(not a std::exception)");
	}

	if (self->_handlingInterruptedCall) {
		self->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		__sanitizer_start_switch_fiber(NULL, self->_stack.base, self->_stack.size);
#endif
		setcontext(&self->_syscallReturnHereDuringInterrupt);
	} else {
#if DSERVER_ASAN
		// we're exiting normally, so we might not re-enter this microthread; tell ASAN to drop the fake stack
		__sanitizer_start_switch_fiber(NULL, self->_asanOldStackBottom, self->_asanOldStackSize);
#endif

		setcontext(&self->_topContext);
	}
	__builtin_unreachable();
};

void DarlingServer::Thread::microthreadContinuation() {
	Thread* self = currentThread().get();
#if DSERVER_ASAN
	__sanitizer_finish_switch_fiber(self->_asanOldFakeStack, &self->_asanOldStackBottom, &self->_asanOldStackSize);
	self->_asanOldFakeStack = nullptr;
#endif

	self->_currentContinuation = std::exchange(self->_continuationCallback, nullptr);
	// FIXME: we probably should never see `_currentContinuation == nullptr`
	if (self->_currentContinuation) {
		self->_currentContinuation();
		self->_currentContinuation = nullptr;
	}

	if (self->_handlingInterruptedCall) {
		self->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		__sanitizer_start_switch_fiber(NULL, self->_stack.base, self->_stack.size);
#endif
		setcontext(&self->_syscallReturnHereDuringInterrupt);
	} else {
#if DSERVER_ASAN
		// see microthreadWorker()
		__sanitizer_start_switch_fiber(NULL, self->_asanOldStackBottom, self->_asanOldStackSize);
#endif
		setcontext(&self->_topContext);
	}
	__builtin_unreachable();
};

void DarlingServer::Thread::doWork() {
	// NOTE: this method MUST NOT use any local variables that require destructors.
	//       this method is actually major UB because the compiler is free to do whatever it likes with the stack,
	//       but we know what reasonable compilers (i.e. GCC and Clang) do with it and we're specifically targeting Clang, so it's okay for us.

	_rwlock.lock();

	if (_deferralState != DeferralState::NotDeferred) {
		microthreadLog.debug() << _tid << "(" << _nstid << "): execution was deferred" << microthreadLog.endLog;
		_deferralState = DeferralState::DeferredPending;
		_rwlock.unlock();
		return;
	}

	if (_running) {
		// the reply of the running call can reach the guest before the running worker finishes, so the guest's next
		// call can schedule us here; the running worker reschedules us in `doneWorking`
		microthreadLog.warning() << _tid << "(" << _nstid << "): attempt to re-run already running microthread on another thread" << microthreadLog.endLog;
		_rerunRequested = true;
		_rwlock.unlock();
		return;
	}

	if (_terminating) {
		goto doneWorking;
	}

	if (_dead && !_activeCall) {
		// should be impossible, since this should be handled in `notifyDead`, but just in case
		_terminating = true;
		goto doneWorking;
	}

	_running = true;
	currentThreadVar = shared_from_this();
	dtape_thread_entering(_dtapeThread);

	returningToThreadTop = false;
	_rwlock.unlock();

	_runningCondvar.notify_all();

	getcontext(&_topContext);

	if (returningToThreadTop) {
		// someone jumped back to the top of the microthread
		// (that means either the microthread has been suspended or it has finished)

#if DSERVER_ASAN
		__sanitizer_finish_switch_fiber(_asanOldFakeStack, &_asanOldStackBottom, &_asanOldStackSize);
		_asanOldFakeStack = nullptr;
#endif

		_rwlock.lock();

		if (!_suspended || _continuationCallback) {
			// we discard the old stack when either:
			//   * we exit normally (i.e. without suspending); this includes syscall returns.
			//   * or when we suspend with a continuation callback.
			stackPool.free(_stack);
		}

		//microthreadLog.debug() << _tid << "(" << _nstid << "): microthread returned to top" << microthreadLog.endLog;
		goto doneWorking;
	} else {
		returningToThreadTop = true;

		_rwlock.lock();

		if (!_pendingCallOverride && _pendingCall && _pendingCall->number() == Call::Number::InterruptEnter) {
			_interrupts.emplace();
			_interrupts.top().savedStack = _stack;
			_interrupts.top().savedContinuation = std::exchange(_currentContinuation, nullptr);
			_stack = StackPool::Stack();
			_interruptedContinuation = _continuationCallback;
			_continuationCallback = nullptr;
			_interrupts.top().interruptedCall = _activeCall;
			_interrupts.top().interruptedCallSinceNs = _activeCallSinceNs;
			_activeCall = nullptr;
		}

		if (_continuationCallback && _pendingCall) {
			// we can only have one of the two
			// happens when a process is SIGKILLed while one of its threads waits with a continuation. The thread's
			// new call wins; its old suspended call can never resume (its stack is gone with a continuation) and is
			// dropped instead of aborting the server.
			if (_pendingCallOverride) {
				throw std::runtime_error("Thread has both a pending call and a pending continuation");
			}
			microthreadLog.error() << _tid << "(" << _nstid << "): pending call " << static_cast<int>(_pendingCall->number()) << " and a pending continuation: continuation dropped" << microthreadLog.endLog;
			_continuationCallback = nullptr;
		}

		if (_suspended && (_pendingCallOverride || !_pendingCall)) {
			if (_pendingCallOverride) {
				microthreadLog.info() << _tid << "(" << _nstid << "): thread was suspended with a pending call override and is now resuming with a pending call" << microthreadLog.endLog;
				if (_pendingCall) {
					// this schedule is used up resuming the interrupted call, not running the stored one (a nested
					// interrupt); `doneWorking` schedules it once the override is gone
					_runPendingCallAfterOverride = true;
				}
			}
			// we were in the middle of processing a call and we need to resume now
			_suspended = false;
			_resumeContext.uc_link = &_topContext;
			_rwlock.unlock();

			if (_continuationCallback) {
				// for continuations, we discard the old stack and start with a new one
				assert(!_stack.isValid());
				stackPool.allocate(_stack);

				// we also ahve to set up the resume context properly with the new stack
				_resumeContext.uc_stack.ss_sp = _stack.base;
				_resumeContext.uc_stack.ss_size = _stack.size;
				_resumeContext.uc_stack.ss_flags = 0;
				_resumeContext.uc_link = &_topContext;
				makecontext(&_resumeContext, microthreadContinuation, 0);
			} else {
				// otherwise, we expect to have a valid stack to continue where we left off
				assert(_stack.isValid());
			}

#if DSERVER_ASAN
			__sanitizer_start_switch_fiber(&_asanOldFakeStack, _stack.base, _stack.size);
#endif

			setcontext(&_resumeContext);
		} else {
			if (!_pendingCall) {
				// if we don't actually have a pending call, we have nothing to do
				goto doneWorking;
			}
			_suspended = false;
			_rwlock.unlock();

			// we might've had a valid stack if we're overwriting a previous suspension, so handle that.
			if (_stack.isValid()) {
				stackPool.free(_stack);
			}

			stackPool.allocate(_stack);

			ucontext_t newContext;
			getcontext(&newContext);
			newContext.uc_stack.ss_sp = _stack.base;
			newContext.uc_stack.ss_size = _stack.size;
			newContext.uc_stack.ss_flags = 0;
			newContext.uc_link = &_topContext;
			makecontext(&newContext, microthreadWorker, 0);

#if DSERVER_ASAN
			__sanitizer_start_switch_fiber(&_asanOldFakeStack, _stack.base, _stack.size);
#endif

			setcontext(&newContext);
		}

		// inform the compiler that it shouldn't do anything that would live past the setcontext calls
		__builtin_unreachable();
	}

doneWorking:
	// we must be holding `_rwlock` when we get here
	// Detach the unlock before publishing that another host may run us.
	// Releasing it can wake a host that immediately suspends with a new lock.
	libsimple_lock_t* unlockMe = std::exchange(_unlockMeWhenSuspending, nullptr);
	if (_running) {
		dtape_thread_exiting(_dtapeThread);
		currentThreadVar = nullptr;
		_running = false;
	}
	bool rerunRequested = std::exchange(_rerunRequested, false);
	bool canRelease = false;
	if (_dead) {
		threadLog.debug() << *this << ": dead thread returning. active call? " << (!!_activeCall ? "true" : "false") << " terminating? " << (_terminating ? "true" : "false") << threadLog.endLog;
	}
	if (_dead && !_activeCall && !_terminating) {
		// this is the case when `notifyDead` notified us we were dead
		// but we had an active call and had to finish it first
		_terminating = true;
		canRelease = true;
	}
	if (_terminating && !_dead) {
		// this will not destroy our thread immediately;
		// the worker thread invoker still holds a reference on us
		_rwlock.unlock();
		notifyDead();
	} else {
		// the flag survives a re-suspension under the override, which would otherwise schedule a resume that spins
		bool runStoredCall = !_pendingCallOverride && std::exchange(_runPendingCallAfterOverride, false);
		if (!_terminating && !_dead && (rerunRequested || (runStoredCall && _pendingCall))) {
			// a call or resume was scheduled while we were running and bailed out, or a call stored under
			// the override had its schedule spent resuming the interrupted call; pending interrupts follow
			// once it finishes
			Server::sharedInstance().scheduleThread(shared_from_this());
		} else if (!_terminating && !_dead && !_pendingCall && !_pendingInterrupts.empty()) {
			// we've just finished or suspended a call, so now's the time to handle interrupts
			_pendingCall = _pendingInterrupts.front();
			_pendingInterrupts.pop();

			if (_pendingCallOverride) {
				// the interrupted call is still suspended under the override; scheduling now would
				// spuriously resume it instead of running the interrupt, so defer until the override clears
				_runPendingCallAfterOverride = true;
			} else {
				Server::sharedInstance().scheduleThread(shared_from_this());
			}
		}

		_rwlock.unlock();
	}
	if (unlockMe) {
		libsimple_lock_unlock(unlockMe);
	}
	_runningCondvar.notify_all();
	if (canRelease) {
		_scheduleRelease();
	}
	return;
};

[[gnu::noinline]] void DarlingServer::Thread::suspend(std::function<void()> continuationCallback, libsimple_lock_t* unlockMe) {
	if (this != currentThread().get()) {
		throw std::runtime_error("Attempt to suspend thread other than current thread");
	}

	if (interruptDisableCount > 0) {
		throw std::runtime_error("Attempt to suspend thread while interrupts disabled");
	}

	_rwlock.lock();
	_suspended = true;
	_rwlock.unlock();

	_unlockMeWhenSuspending = unlockMe;

	getcontext(&_resumeContext);

	_rwlock.lock();
	if (_suspended) {
		if (continuationCallback) {
			// when suspendeding with a continuation, the current continuation and call are discarded (since they can no longer be safely returned to)
			_currentContinuation = nullptr;

			_continuationCallback = std::move(continuationCallback);
		}
		// jump back to the top of the microthread
		_rwlock.unlock();

#if DSERVER_ASAN
		// if we have a continuation, we don't expect to come back here
		__sanitizer_start_switch_fiber((_continuationCallback) ? nullptr : &_asanOldFakeStack, _asanOldStackBottom, _asanOldStackSize);
#endif

		setcontext(&_topContext);
		__builtin_unreachable();
	} else {
		// we've been resumed

		// make sure we don't have a continuation when we get here;
		// if we do, that means that doWork() failed to do its job for the continuation case
		assert(!_continuationCallback);

		_rwlock.unlock();

#if DSERVER_ASAN
		__sanitizer_finish_switch_fiber(_asanOldFakeStack, &_asanOldStackBottom, &_asanOldStackSize);
		_asanOldFakeStack = nullptr;
#endif
	}
};

void DarlingServer::Thread::resume() {
	{
		std::shared_lock lock(_rwlock);
		if (!_suspended) {
			// maybe we should throw an error here?
			return;
		}
	}

	Server::sharedInstance().scheduleThread(shared_from_this());
};

void DarlingServer::Thread::terminate() {
	if (_process) {
		if (_process.get() != Process::kernelProcess().get()) {
			throw std::runtime_error("terminate() called on non-kernel thread");
		}
	} else {
		throw std::runtime_error("terminate() called on non-kernel thread");
	}

	_rwlock.lock();
	_terminating = true;

	if (currentThread().get() == this) {
		// if it's the current thread, just suspend it;
		// when we return to the "top" of the microthread,
		// doWork() will see that it's terminating and clean up
		_rwlock.unlock();
		suspend();
		throw std::runtime_error("terminate() on current kernel thread returned");
	} else {
		// if it's not the current thread and it's not currently running, just tell it died;
		// it should die once the caller releases their reference(s) on us
		if (!_running) {
			_rwlock.unlock();
			notifyDead();
		} else {
			// otherwise, if it IS running, once it returns to the microthread "top" and sees `_terminating = true`, it'll unregister itself
			_rwlock.unlock();
		}
	}
};

// Returning a value prevents the compiler from treating this as a pure TLS
// address computation and reusing that address after a microthread migrates.
[[gnu::noinline]] std::shared_ptr<DarlingServer::Thread> DarlingServer::Thread::currentThread() {
	return currentThreadVar;
};

void DarlingServer::Thread::setupKernelThread(std::function<void()> startupCallback) {
	std::unique_lock lock(_rwlock);
	_continuationCallback = startupCallback;
	_suspended = true;
	getcontext(&_resumeContext);
};

void DarlingServer::Thread::releaseCurrentContinuation() {
	if (currentThread().get() != this) {
		throw std::runtime_error("releaseCurrentContinuation() called on a thread other than the current one");
	}
	// Moved out first: the continuation may hold the last reference on something whose destructor looks at us.
	auto continuation = std::exchange(_currentContinuation, nullptr);
	continuation = nullptr;
};

void DarlingServer::Thread::startKernelThread(std::function<void()> startupCallback) {
	setupKernelThread(startupCallback);
	resume();
};

void DarlingServer::Thread::impersonate(std::shared_ptr<Thread> thread) {
	std::shared_ptr<Thread> oldThread;

	if (thread) {
		// prevent the thread from running while we're impersonating it
		// FIXME: this may lead to blocking natively while we're on a microthread.
		//        we would prefer to block using duct-taped facilities instead.
		{
			std::unique_lock lock(thread->_rwlock);
			thread->_deferLocked(true, lock);
			thread->_running = true;
		}
		thread->_runningCondvar.notify_all();
	}

	{
		std::unique_lock lock(_rwlock);
		oldThread = _impersonating;
		_impersonating = thread;
	}

	if (oldThread) {
		{
			std::unique_lock lock(oldThread->_rwlock);
			oldThread->_running = false;
			oldThread->_undeferLocked(lock);
		}
		oldThread->_runningCondvar.notify_all();
	}
};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Thread::impersonatingThread() const {
	std::shared_lock lock(_rwlock);
	return _impersonating;
};

void DarlingServer::Thread::interruptDisable() {
	++interruptDisableCount;
};

void DarlingServer::Thread::interruptEnable() {
	if (interruptDisableCount-- == 0) {
		throw std::runtime_error("interruptEnable() called when already enabled");
	}
};

void DarlingServer::Thread::syscallReturn(int resultCode) {
	Thread* self = currentThread().get();
	if (!self) {
		throw std::runtime_error("syscallReturn() called with no current thread");
	}

	{
		auto call = (self->_interruptedForSignal) ? self->_interrupts.top().interruptedCall : self->_activeCall;
		if (!call || !call->isXNUTrap()) {
			throw std::runtime_error("Attempt to return from syscall on thread with no active syscall");
		}
		if (call->isBSDTrap()) {
			call->sendBSDReply(resultCode, self->_bsdReturnValue);
		} else {
			call->sendBasicReply(resultCode);
		}
	}

	if (self->_interruptedForSignal) {
		self->_didSyscallReturnDuringInterrupt = true;
#if DSERVER_ASAN
		if (self->_handlingInterruptedCall) {
			__sanitizer_start_switch_fiber(nullptr, self->_stack.base, self->_stack.size);
		}
#endif
		setcontext(&self->_syscallReturnHereDuringInterrupt);
		__builtin_unreachable();
	}

	// jump back to the top of the thread
#if DSERVER_ASAN
	__sanitizer_start_switch_fiber(nullptr, self->_asanOldStackBottom, self->_asanOldStackSize);
#endif
	setcontext(&self->_topContext);
	__builtin_unreachable();
};

static std::queue<std::function<void()>> kernelAsyncRunnerQueue;

// we have to use a regular lock here because it needs to be lockable from both a microthread and normal thread context.
// additionally, it's only locked for brief periods.
//
// we use libsimple_lock_t so we can pass it to `suspend` to unlock it after suspending.
// XXX: we could use a std::mutex if we add an overload to `suspend` for it.
static libsimple_lock_t kernelAsyncRunnerQueueLock;
static dtape_semaphore_t* kernelAsyncRunnerQueueSempahore = nullptr;
static uint64_t kernelAsyncRunnersAvailable = 0;
static std::vector<std::shared_ptr<DarlingServer::Thread>> permanentKernelAsyncRunners;

#define MAX_PERMANENT_KERNEL_RUNNERS 10

static void kernelAsyncRunnerThreadWorker(bool permanent, std::shared_ptr<DarlingServer::Thread> self) {
	do {
		// we're going to wait for work; we're available now.
		libsimple_lock_lock(&kernelAsyncRunnerQueueLock);
		++kernelAsyncRunnersAvailable;
		libsimple_lock_unlock(&kernelAsyncRunnerQueueLock);

		if (!dtape_semaphore_down_simple(kernelAsyncRunnerQueueSempahore)) {
			// we were interrupted. go again if we're permanent; otherwise, die.
			libsimple_lock_lock(&kernelAsyncRunnerQueueLock);
			--kernelAsyncRunnersAvailable;
			libsimple_lock_unlock(&kernelAsyncRunnerQueueLock);

			if (permanent) {
				continue;
			} else {
				break;
			}
		}

		libsimple_lock_lock(&kernelAsyncRunnerQueueLock);

		if (kernelAsyncRunnerQueue.empty()) {
			// we didn't find any work (we were probably awoken spuriously).
			// go again if we're permanent; otherwise, die.
			--kernelAsyncRunnersAvailable;
			libsimple_lock_unlock(&kernelAsyncRunnerQueueLock);

			if (permanent) {
				continue;
			} else {
				break;
			}
		}

		// we're going to perform some work; we're no longer available
		--kernelAsyncRunnersAvailable;

		auto func = kernelAsyncRunnerQueue.front();
		kernelAsyncRunnerQueue.pop();

		libsimple_lock_unlock(&kernelAsyncRunnerQueueLock);

		// perform the work. A throw here had no catch on the way up, and std::terminate ended the server: the work is
		// dropped instead, and said in the log
		try {
			func();
		} catch (const std::exception& e) {
			threadLog.error() << "kernel work threw (" << e.what() << "); dropped" << threadLog.endLog;
		} catch (...) {
			threadLog.error() << "kernel work threw (not a std::exception); dropped" << threadLog.endLog;
		}
	} while (permanent);

	// this function runs as the thread's continuation, the std::bind object that holds another copy of
	// `self`. It never returns from here (terminate() suspends for good), so that copy would keep every temporary
	// runner alive forever, and with it its microthread stack: drop the continuation too. Hold no shared_ptr on
	// this stack across terminate() either (not even the temporary of `currentThread()->terminate()`): the stack
	// is abandoned, never unwound. The worker running us and notifyDead()'s self-reference keep the thread alive
	// until it has left this stack.
	self = nullptr;
	DarlingServer::Thread* current = DarlingServer::Thread::currentThread().get();
	current->releaseCurrentContinuation();
	current->terminate();
	__builtin_unreachable();
};

void DarlingServer::Thread::kernelAsync(std::function<void()> fn) {
	static bool inited = []() {
		kernelAsyncRunnerQueueSempahore = dtape_semaphore_create(Process::kernelProcess()->_dtapeTask, 0);
		return true;
	}();

	libsimple_lock_lock(&kernelAsyncRunnerQueueLock);
	std::exception_ptr spawnFailure;
	try {
		kernelAsyncRunnerQueue.push(fn);
		if (kernelAsyncRunnersAvailable == 0) {
			// we need to get some work done, but there are no workers available.
			// if we have less workers than the max permanent number of workers,
			// let's spawn a permanent worker. otherwise, just spawn a temporary worker.
			auto thread = std::make_shared<Thread>(KernelThreadConstructorTag());
			auto permanent = permanentKernelAsyncRunners.size() < MAX_PERMANENT_KERNEL_RUNNERS;
			thread->startKernelThread(std::bind(kernelAsyncRunnerThreadWorker, permanent, thread));
			if (permanent) {
				permanentKernelAsyncRunners.push_back(std::move(thread));
			}
		}
	} catch (...) {
		// out of memory here (std::bad_alloc, a failed mmap) left the queue lock held, and every runner and
		// every later kernelAsync() waited for it forever. A job that made it into the queue is still handed to the
		// runners there are.
		spawnFailure = std::current_exception();
	}
	libsimple_lock_unlock(&kernelAsyncRunnerQueueLock);

	// increment the semaphore to let workers know there's work available.
	dtape_semaphore_up(kernelAsyncRunnerQueueSempahore);

	if (spawnFailure) {
		std::rethrow_exception(spawnFailure);
	}
};

void DarlingServer::Thread::kernelSync(std::function<void()> fn) {
	std::mutex mutex;
	std::condition_variable condvar;
	bool done = false;
	std::exception_ptr failure;

	kernelAsync([&]() {
		try {
			fn();
		} catch (...) {
			failure = std::current_exception();
		}

		{
			std::unique_lock lock2(mutex);
			done = true;
			// The caller can return once it observes done. Notify before it can
			// acquire the mutex and destroy the condition variable.
			condvar.notify_all();
		}
	});

	{
		std::unique_lock lock(mutex);
		condvar.wait(lock, [&]() {
			return done;
		});
	}
	if (failure) {
		std::rethrow_exception(failure);
	}
};

static DarlingServer::WorkQueue<std::function<void()>>& blockingWorkQueue() {
	// any number of threads: work that waits (e.g. for a file a guest process serves) must not hold up other work
	static DarlingServer::WorkQueue<std::function<void()>> queue([](std::function<void()> work) {
		work();
	}, true);
	return queue;
};

void DarlingServer::Thread::runBlocking(std::function<void()> fn) {
	// not a shared_ptr: like `work`, it would leak with a discarded stack; the queued work keeps us alive
	Thread* self = currentThread().get();
	if (!self || interruptDisableCount > 0) {
		fn();
		return;
	}

	// shared with the blocking worker rather than kept on our stack, which can be discarded while the work runs
	struct Work {
		std::function<void()> fn;
		libsimple_lock_t gate = LIBSIMPLE_LOCK_INITIALIZER;
		bool done = false;
		std::exception_ptr error;
	};
	auto work = std::make_shared<Work>();
	work->fn = std::move(fn);

	// the gate is held from before the work is queued until we are suspended (the server unlocks it then),
	// so the worker can't miss us when it finishes
	libsimple_lock_lock(&work->gate);
	blockingWorkQueue().push([work, self = self->shared_from_this()]() {
		try {
			work->fn();
		} catch (...) {
			work->error = std::current_exception();
		}
		// what it captured goes now, even if our stack (with the last reference to `work`) is discarded
		work->fn = nullptr;
		// with the gate held, we are either suspended below or about to see `done`
		libsimple_lock_lock(&work->gate);
		work->done = true;
		self->resume();
		libsimple_lock_unlock(&work->gate);
	});

	// stay suspended until the work is done: we may be woken before that (e.g. to handle a signal)
	while (!work->done) {
		self->suspend(nullptr, &work->gate);
		libsimple_lock_lock(&work->gate);
	}
	libsimple_lock_unlock(&work->gate);

	if (work->error) {
		std::rethrow_exception(work->error);
	}
};

std::shared_ptr<DarlingServer::Thread> DarlingServer::Thread::threadForPort(uint32_t thread_port) {
	// prevent the target thread from dying by taking the global thread registry lock
	auto registryLock = threadRegistry().scopedLock();

	dtape_thread_t* thread_handle = dtape_thread_for_port(thread_port);
	if (!thread_handle) {
		return nullptr;
	}

	Thread* thread = static_cast<Thread*>(dtape_thread_context(thread_handle));
	if (!thread) {
		return nullptr;
	}

	return thread->shared_from_this();
};

void DarlingServer::Thread::loadStateFromUser(dserver_rpc_architecture_t callerArchitecture, uint64_t threadState, uint64_t floatState) {
	int ret = dtape_thread_load_state_from_user(_dtapeThread, callerArchitecture, threadState, floatState);
	if (ret != 0) {
		throw std::system_error(-ret, std::generic_category());
	}
};

void DarlingServer::Thread::saveStateToUser(dserver_rpc_architecture_t callerArchitecture, uint64_t threadState, uint64_t floatState) {
	int ret = dtape_thread_save_state_to_user(_dtapeThread, callerArchitecture, threadState, floatState);
	if (ret != 0) {
		throw std::system_error(-ret, std::generic_category());
	}
};

int DarlingServer::Thread::pendingSignal() const {
	std::shared_lock lock(_rwlock);
	return (_interrupts.empty()) ? 0 : _interrupts.top().signal;
};

int DarlingServer::Thread::setPendingSignal(int signal) {
	std::unique_lock lock(_rwlock);
	if (_interrupts.empty()) {
		// no interrupt marker to set is not an error: processSignal() tolerates the same state and
		// pendingSignal() already answers 0 for it
		static bool reportedMissingInterrupt = false;
		if (!reportedMissingInterrupt) {
			reportedMissingInterrupt = true;
			static DarlingServer::Log log("thread");
			log.error() << "[set-pending-signal-no-interrupt] setting a pending signal without an "
				"interrupt context tid=" << _tid << " nstid=" << _nstid << log.endLog;
		}
		return 0;
	}
	int pendingSignal = _interrupts.top().signal;
	_interrupts.top().signal = signal;
	return pendingSignal;
};

void DarlingServer::Thread::processSignal(int bsdSignalNumber, int linuxSignalNumber, int code, uintptr_t signalAddress, dserver_rpc_architecture_t callerArchitecture, uintptr_t threadStateAddress, uintptr_t floatStateAddress, const std::optional<dtape_exception_state_t>& exceptionState) {
	try {
		loadStateFromUser(callerArchitecture, threadStateAddress, floatStateAddress);
	} catch (std::system_error e) {
		// as in waitWhileUserSuspended (process killed meanwhile)
		threadLog.warning() << *this << ": failed to load state from user in processSignal: " << e.code() << " (" << e.what() << ")" << threadLog.endLog;
		return;
	}
	dtape_thread_set_exception_state(_dtapeThread, exceptionState ? &*exceptionState : nullptr);

	{
		std::unique_lock lock(_rwlock);
		// a signal processed outside an interrupt: there is no interrupt to take it (top() of an empty stack)
		if (_interrupts.empty()) {
			throw std::system_error(EINVAL, std::generic_category());
		}
		_interrupts.top().signal = 0;
		_processingSignal = true;
	}

	dtape_thread_process_signal(_dtapeThread, bsdSignalNumber, linuxSignalNumber, code, signalAddress);

	// LLDB commonly suspends the thread upon reception of an exception and assumes
	// that the thread will stay suspended after replying to the exception message,
	// until thread_resume() is called.
	dtape_thread_wait_while_user_suspended(_dtapeThread);

	// a classically traced process stops for the signal it is about to take, and takes what its tracer chooses
	if (auto process = this->process()) {
		while (pendingSignal() != 0) {
			auto stop = process->beginClassicStop(pendingSignal());
			if (stop == Process::ClassicStop::None) {
				break;
			}
			dtape_thread_wait_while_user_suspended(_dtapeThread);
			if (stop == Process::ClassicStop::Stopped) {
				setPendingSignal(process->classicResumeSignal());
				break;
			}
			// that was another thread's stop; this signal gets its own
		}
	}

	{
		std::unique_lock lock(_rwlock);
		_processingSignal = false;
	}

	saveStateToUser(callerArchitecture, threadStateAddress, floatStateAddress);
};

void DarlingServer::Thread::handleSignal(int signal) {
	std::unique_lock lock(_rwlock);
	if (_processingSignal) {
		_interrupts.top().signal = signal;
	} else {
		throw std::runtime_error("Attempt to handle signal while not processing signal");
	}
};

void DarlingServer::Thread::setPendingCallOverride(bool pendingCallOverride) {
	std::unique_lock lock(_rwlock);
	_pendingCallOverride = pendingCallOverride;
};

/*
 * server-to-client (S2C) calls are used by darlingserver to invoke certain functions within managed processes
 * for which there is no in-server alterative.
 *
 * for example, memory allocation can only be done by the managed process itself; there is no Linux syscall to allocate memory in another process.
 * therefore, we have to ask the process to do it for us.
 *
 * an alternative to this system is ptrace. we can attach to the managed process and execute any function we like.
 * this is made even easier by the fact that we have our own code in the managed process, meaning we can help out the server by
 * providing thunks for it to execute that already include a debug trap.
 * the problem with this alternative is that there's no good way to tell when the child is done executing the function:
 *   * we could block with waitpid, but then that would block the worker thread for an indeterminate amount of time (and we want to avoid that).
 *   * we could have the main event loop poll periodically, but polling is undesirable.
 * additionally, if someone else is already ptracing that process, we lose the ability to execute code with this approach.
 * therefore, we have this RPC-based system instead.
 *
 * in order to perform an S2C call, however, the target thread MUST be waiting for a message from the server.
 * thus, when we want to perform an S2C call on a thread that isn't waiting for a message, we send it a real-time signal
 * to ask it to execute the S2C call. the signal is handled with the normal wrappers (interrupt_enter and interrupt_exit)
 * to properly handle the case when we may be accidentally interrupting an ongoing call in the thread (since we may have raced
 * with thread trying to perform a server call).
 */

static DarlingServer::Log s2cLog("s2c");

static_assert(dserver_callnum_s2c == DSERVER_S2C_CALL_NUMBER);

//
// S2C calls and the death of the thread they are made on
//
// A thread that dies never answers an S2C call another thread waits for on it (e.g. a debugger's mach_vm_protect on a
// stopped task that is then killed), and the waits must not outlive the semaphores. So:
// - every S2C call pins the thread's S2C semaphores while it runs (`_s2cPin()`); a released thread destroys them only
//   once no pin is left (`_s2cRetire()`, `_s2cUnpin()`);
// - a call on a dead thread fails at once with ESRCH;
// - the death wakes every S2C wait (`_s2cWakeForDeath()`); a woken wait sees the dead thread, wakes the next waiter on
//   the same semaphore, and fails its call with ESRCH (`_s2cFailIfDead()`).
//

bool DarlingServer::Thread::_s2cPin(bool evenIfDead) {
	std::unique_lock lock(_rwlock);
	if (_s2cRetired || (_dead && !evenIfDead)) {
		return false;
	}
	++_s2cPins;
	return true;
};

void DarlingServer::Thread::_s2cUnpin() {
	std::vector<dtape_semaphore_t*> detached;
	std::array<dtape_semaphore_t*, 4> semaphores {};
	{
		std::unique_lock lock(_rwlock);
		if (--_s2cPins > 0) {
			return;
		}
		// an exec detached these from the thread while we were pinned (see `Process::notifyCheckin()`); the wake that
		// was mid-signal (or the call that was running) is done now, so nothing is using them
		detached.swap(_s2cDetachedSemaphores);
		if (_s2cRetired) {
			semaphores = { std::exchange(_s2cPerformSempahore, nullptr), std::exchange(_s2cReplySempahore, nullptr),
				std::exchange(_s2cInterruptEnterSemaphore, nullptr), std::exchange(_s2cInterruptExitSemaphore, nullptr) };
		}
	}
	for (auto semaphore: semaphores) {
		if (semaphore) {
			dtape_semaphore_destroy(semaphore);
		}
	}
	for (auto semaphore: detached) {
		if (semaphore) {
			dtape_semaphore_destroy(semaphore);
		}
	}
};

void DarlingServer::Thread::_s2cRetire() {
	{
		std::unique_lock lock(_rwlock);
		_s2cRetired = true;
		// the last pin destroys them
		++_s2cPins;
	}
	_s2cUnpin();
};

void DarlingServer::Thread::_s2cWakeForDeath() {
	if (!_s2cPin(true)) {
		return;
	}
	// A thread the server starts itself (the waiter of a port set kqchan, for one) has no S2C semaphores, and the exec
	// path replaces the main thread's (process.cpp). Take the pointers under the lock that path swaps them under; the
	// pin taken above keeps them alive through the signals below, because an exec leaves the semaphores it replaced to
	// the last unpin to destroy (see `_s2cUnpin()`).
	// The lock is not held across `dtape_semaphore_up()`: a signal wakes a waiter of that semaphore and resumes its
	// microthread, and `Thread::resume()` takes this same lock.
	std::array<dtape_semaphore_t*, 3> semaphores {};
	{
		std::unique_lock lock(_rwlock);
		semaphores = { _s2cPerformSempahore, _s2cInterruptEnterSemaphore, _s2cReplySempahore };
	}
	for (auto semaphore: semaphores) {
		if (semaphore) {
			dtape_semaphore_up(semaphore);
		}
	}
	_s2cUnpin();
};

// after a wait of an S2C call: if the thread died, pass the wake-up on to the next waiter on the same semaphore, give
// up the call's turn (if it had it), and fail the call
bool DarlingServer::Thread::_s2cFailIfDead(dtape_semaphore_t* wokenFrom, bool holdsPerformToken, int& outErrno) {
	if (!isDead()) {
		return false;
	}
	s2cLog.debug() << *this << ": thread died; failing the S2C call" << s2cLog.endLog;
	if (wokenFrom) {
		dtape_semaphore_up(wokenFrom);
	}
	if (holdsPerformToken) {
		dtape_semaphore_up(_s2cPerformSempahore);
	}
	outErrno = ESRCH;
	return true;
};

std::optional<DarlingServer::Message> DarlingServer::Thread::_s2cPerform(Message&& call, dserver_s2c_msgnum_t expectedReplyNumber, size_t expectedReplySize, int& outErrno, size_t staleMappingLength, bool staleMappingReusable) {
	if (!_s2cPin(false)) {
		outErrno = ESRCH;
		return std::nullopt;
	}
	auto reply = _s2cPerformPinned(std::move(call), expectedReplyNumber, expectedReplySize, outErrno, staleMappingLength, staleMappingReusable);
	_s2cUnpin();
	return reply;
};

std::optional<DarlingServer::Message> DarlingServer::Thread::_s2cPerformPinned(Message&& call, dserver_s2c_msgnum_t expectedReplyNumber, size_t expectedReplySize, int& outErrno, size_t staleMappingLength, bool staleMappingReusable) {
	// no message is sent while `_rwlock` is held: a send can run a message's failure callback, which takes it
	std::optional<Message> reply = std::nullopt;
	bool usingInterrupt = false;
	uint32_t sequence = 0;

	// an interrupted wait means a signal is being delivered to the current thread (or it is being suspended or killed).
	// whatever call it is making is abandoned; let that call be restarted once the signal has been handled
	// (see the `current_thread_take_s2c_interrupted` duct-tape hook) instead of failing it because of the signal.
	auto abandonedForInterrupt = [&]() {
		currentThread()->_s2cInterrupted = true;
		outErrno = EINTR;
		return std::nullopt;
	};

	// a failed or interrupted S2C call must never take the server down: every failure is reported to the caller
	// as `std::nullopt` plus an errno value, and the caller turns that into an error for the single operation.

	// at least for now, in order to wait for the S2C reply, we need the calling thread to be a microthread,
	// so that waiting on the duct-taped semaphore will work
	if (!currentThread()) {
		s2cLog.error() << *this << ": S2C call attempted outside of a microthread" << s2cLog.endLog;
		outErrno = EINVAL;
		return std::nullopt;
	}

	// a call that is being finished while its thread enters a signal handler (see `_handleInterruptEnterForCurrentThread`)
	// must not wait: a suspension in that state isn't resumed correctly. its S2C waits have just been interrupted anyway,
	// so don't send a new call (EAGAIN: nothing was sent); the call is restarted after the handler instead.
	auto finishingInterruptedCall = [&]() {
		if (!currentThread()->_interruptedForSignal) {
			return false;
		}
		currentThread()->_s2cInterrupted = true;
		outErrno = EAGAIN;
		return true;
	};

	if (finishingInterruptedCall()) {
		return std::nullopt;
	}

	// first get rid of what abandoned mmap calls left behind
	_s2cUndoStaleMappings();

	// (the signal may have arrived while doing that)
	if (finishingInterruptedCall()) {
		return std::nullopt;
	}

	// make sure we're the only one performing an S2C call on this thread
	if (!dtape_semaphore_down_simple(_s2cPerformSempahore)) {
		// got interrupted while waiting
		return abandonedForInterrupt();
	}
	if (_s2cFailIfDead(nullptr, true, outErrno)) {
		return std::nullopt;
	}

	s2cLog.debug() << *this << ": Going to perform S2C call" << s2cLog.endLog;

	{
		std::unique_lock lock(_rwlock);

		if (std::any_of(_s2cStaleCalls.begin(), _s2cStaleCalls.end(), [](const auto& call) { return call.usedInterrupt; })) {
			// an earlier call made through the S2C interrupt was abandoned and the client hasn't answered it yet.
			// its interrupt handler waits for us and performs nothing but that call; fail this call instead.
			// (abandoned calls of other kinds don't matter: replies are told apart by their sequence number)
			lock.unlock();
			s2cLog.debug() << *this << ": Previous S2C call still unanswered; not sending another one" << s2cLog.endLog;
			dtape_semaphore_up(_s2cPerformSempahore);
			if (currentThread().get() == this) {
				// that call was abandoned for a signal, and the client answers it before it gets the reply to this call;
				// a call that can be restarted is better restarted (it finds the client caught up) than failed
				_s2cInterrupted = true;
			}
			outErrno = EAGAIN;
			return std::nullopt;
		}

		if (!_activeCall) {
			// signal the thread that we want to perform an S2C call and wait for it to give us the green light
			lock.unlock();
			s2cLog.debug() << *this << ": Sending S2C signal" << s2cLog.endLog;
			usingInterrupt = true;
			sendSignal(LINUX_SIGRTMIN + 1);
			if (!dtape_semaphore_down_simple(_s2cInterruptEnterSemaphore)) {
				// got interrupted while waiting.
				// the thread will still run its S2C handler; make sure it isn't kept waiting for us.
				lock.lock();
				if (_s2cInterruptEntered) {
					// the handler already got as far as giving us the green light (it raises the semaphore right after setting the flag),
					// so it is now waiting for us to let it go. take the green light and let it go.
					_s2cInterruptEntered = false;
					lock.unlock();
					while (!dtape_semaphore_down_simple(_s2cInterruptEnterSemaphore)) {
						// the handler raises the semaphore without blocking first, so this wait is short; just retry
					}
					dtape_semaphore_up(_s2cInterruptExitSemaphore);
				} else {
					// the handler hasn't got there yet; it checks this count under the same lock and won't wait for us
					++_s2cInterruptAbandoned;
					lock.unlock();
				}
				dtape_semaphore_up(_s2cPerformSempahore);
				return abandonedForInterrupt();
			}
			if (_s2cFailIfDead(_s2cInterruptEnterSemaphore, true, outErrno)) {
				return std::nullopt;
			}
			s2cLog.debug() << *this << ": Got green light to perform S2C call" << s2cLog.endLog;
			lock.lock();
			_s2cInterruptEntered = false;
		} else if (currentThread().get() != this) {
			// we have an active call, so the client is waiting for a reply and is able to perform an S2C call,
			// but we're not the active thread. thus, in order to guarantee the client doesn't receive a reply
			// and stop waiting before we get a chance to perform our S2C call, let's make sure replies are deferred.
			_deferReplyForS2C = true;
		}

		call.setAddress(_address);
		sequence = ++_s2cSequence;
		reinterpret_cast<dserver_s2c_callhdr_t*>(call.data().data())->sequence = sequence;
		_s2cCallInFlight = true;
	}

	s2cLog.debug() << *this << ": Going to send S2C message" << s2cLog.endLog;

	// a dropped call is never answered, so the wait below would last for ever
	call.setSendFailureCallback([weakSelf = weak_from_this(), sequence](int err) {
		auto self = weakSelf.lock();
		if (!self || !self->_s2cPin(true)) {
			return;
		}
		bool wake = false;
		bool releaseInterrupt = false;
		{
			std::unique_lock lock(self->_rwlock);
			if (self->_s2cCallInFlight && self->_s2cSequence == sequence) {
				if (!self->_s2cSendFailed) {
					self->_s2cSendFailed = true;
					self->_s2cSendFailedErrno = err;
					wake = true;
				}
			} else {
				// if the call was abandoned meanwhile: it never reached the client, so nothing was mapped and nothing is undone
				auto& calls = self->_s2cStaleCalls;
				auto it = std::find_if(calls.begin(), calls.end(), [&](const auto& call) { return call.sequence == sequence; });
				if (it != calls.end()) {
					releaseInterrupt = it->usedInterrupt;
					calls.erase(it);
				}
			}
		}
		if (wake && self->_s2cReplySempahore) {
			dtape_semaphore_up(self->_s2cReplySempahore);
		}
		if (releaseInterrupt) {
			dtape_semaphore_up(self->_s2cInterruptExitSemaphore);
		}
		self->_s2cUnpin();
	});

	// send the call
	Server::sharedInstance().sendMessage(std::move(call));

	// now let's wait for the reply.
	// the semaphore count is only a wakeup; the reply itself lives in `_s2cReply`, so keep waiting
	// if we were woken without one (e.g. for a reply we already took after an interrupted wait).
	while (true) {
		bool interrupted = !dtape_semaphore_down_simple(_s2cReplySempahore);
		std::optional<Message> deferredToSend = std::nullopt;

		std::unique_lock lock(_rwlock);

		// whatever the outcome, the flag must not outlive this call
		const bool sendFailed = std::exchange(_s2cSendFailed, false);
		const int sendFailedErrno = std::exchange(_s2cSendFailedErrno, 0);

		// takes the replies that were deferred while this call was in flight; the caller sends it after releasing `_rwlock`
		auto takeDeferredLocked = [&]() {
			if (_deferReplyForS2C) {
				_deferReplyForS2C = false;
				if (_deferredReply) {
					deferredToSend = std::move(_deferredReply);
					_deferredReply = std::nullopt;
				}
			}
		};

		if (_s2cReply) {
			reply = std::move(_s2cReply);
			_s2cReply = std::nullopt;
		} else if (_dead) {
			// the thread died without answering
			_s2cCallInFlight = false;
			takeDeferredLocked();
			lock.unlock();
			if (deferredToSend) {
				Server::sharedInstance().sendMessage(std::move(*deferredToSend));
			}
			_s2cFailIfDead(_s2cReplySempahore, true, outErrno);
			return std::nullopt;
		} else if (sendFailed) {
			// a dropped call is never answered, so it must not become a stale reply (the interrupted branch below)
			outErrno = sendFailedErrno ? sendFailedErrno : EIO;
			_s2cCallInFlight = false;
			takeDeferredLocked();
			lock.unlock();
			if (deferredToSend) {
				Server::sharedInstance().sendMessage(std::move(*deferredToSend));
			}
			if (usingInterrupt) {
				// the guest is parked in its S2C signal handler until this is raised; no reply will come to do it
				dtape_semaphore_up(_s2cInterruptExitSemaphore);
			}
			dtape_semaphore_up(_s2cPerformSempahore);
			return std::nullopt;
		} else if (interrupted) {
			// the client has been asked to perform the call (and will still do so), but we're not going to wait for it.
			// remember that its reply is stale when it arrives. signal handlers that never return leave calls that are
			// never answered, so don't keep more than could still be.
			if (_s2cStaleCalls.size() >= s2cStaleCallsMax) {
				_s2cStaleCalls.erase(_s2cStaleCalls.begin());
			}
			_s2cStaleCalls.push_back({ sequence, usingInterrupt, staleMappingLength, staleMappingReusable });
			_s2cCallInFlight = false;

			// if we had replies deferred, release them: the client handles the S2C call first (it was sent first),
			// so it doesn't matter that the reply to the interrupted call is still to come.
			takeDeferredLocked();

			lock.unlock();
			if (deferredToSend) {
				Server::sharedInstance().sendMessage(std::move(*deferredToSend));
			}
			s2cLog.debug() << *this << ": S2C reply wait interrupted; reply will be discarded" << s2cLog.endLog;
			dtape_semaphore_up(_s2cPerformSempahore);
			return abandonedForInterrupt();
		} else {
			continue;
		}

		_s2cCallInFlight = false;

		// if we had replies deferred, now's the time to send them
		takeDeferredLocked();
		lock.unlock();
		if (deferredToSend) {
			Server::sharedInstance().sendMessage(std::move(*deferredToSend));
		}
		break;
	}

	s2cLog.debug() << *this << ": Received S2C reply" << s2cLog.endLog;
	s2cLog.debug() << *this << ": Done performing S2C call" << s2cLog.endLog;

	// we're done performing the call; allow others to have a chance at performing an S2C call on this thread
	dtape_semaphore_up(_s2cPerformSempahore);

	if (usingInterrupt) {
		// if we used the S2C signal to perform the call, then the s2c_perform call is currently waiting for us to finish;
		// let it know that we're done
		s2cLog.debug() << *this << ": Allowing thread to resume from S2C interrupt" << s2cLog.endLog;
		dtape_semaphore_up(_s2cInterruptExitSemaphore);
	}

	// partially validate the reply.
	// a malformed reply can only come from a misbehaving client, so it fails this one call (it is not fatal to the server).

	if (reply->data().size() != expectedReplySize) {
		s2cLog.error() << *this << ": Invalid S2C reply: unexpected size " << reply->data().size() << " (expected " << expectedReplySize << ")" << s2cLog.endLog;
		outErrno = EPROTO;
		return std::nullopt;
	}

	auto replyHeader = reinterpret_cast<dserver_s2c_replyhdr_t*>(reply->data().data());
	if (replyHeader->s2c_number != expectedReplyNumber) {
		s2cLog.error() << *this << ": Invalid S2C reply: unexpected S2C reply number" << s2cLog.endLog;
		outErrno = EPROTO;
		return std::nullopt;
	}

	return std::move(*reply);
};

void DarlingServer::Thread::_s2cNoteStaleMapping(const Message& staleReply, size_t length, bool reusable) {
	if (staleReply.data().size() != sizeof(dserver_s2c_reply_mmap_t)) {
		return;
	}

	auto reply = reinterpret_cast<const dserver_s2c_reply_mmap_t*>(staleReply.data().data());
	if (reply->header.s2c_number != dserver_s2c_msgnum_mmap || reply->errno_result != 0 || reply->address == (uint64_t)(uintptr_t)MAP_FAILED) {
		return;
	}

	std::unique_lock lock(_rwlock);
	(reusable ? _s2cReusableStaleMappings : _s2cStaleMappings).emplace_back(reply->address, length);
};

uintptr_t DarlingServer::Thread::_takeReusableStaleMapping(size_t length) {
	std::unique_lock lock(_rwlock);
	for (auto it = _s2cReusableStaleMappings.begin(); it != _s2cReusableStaleMappings.end(); ++it) {
		if (it->second == length) {
			uintptr_t address = it->first;
			_s2cReusableStaleMappings.erase(it);
			return address;
		}
	}
	return 0;
};

void DarlingServer::Thread::_s2cUndoStaleMappings() {
	std::vector<std::pair<uintptr_t, size_t>> mappings;

	{
		std::unique_lock lock(_rwlock);
		mappings.swap(_s2cStaleMappings);
		mappings.insert(mappings.end(), _s2cReusableStaleMappings.begin(), _s2cReusableStaleMappings.end());
		_s2cReusableStaleMappings.clear();
	}

	// nobody owns these mappings: the calls that made them failed (or were restarted) and the addresses were never handed out
	for (size_t i = 0; i < mappings.size(); ++i) {
		int err = 0;
		if (_munmap(mappings[i].first, mappings[i].second, err) < 0 && (err == EAGAIN || err == EINVAL)) {
			// the call wasn't sent; try again next time
			std::unique_lock lock(_rwlock);
			_s2cStaleMappings.insert(_s2cStaleMappings.end(), mappings.begin() + i, mappings.end());
			break;
		}
	}
};

uintptr_t DarlingServer::Thread::_mmap(uintptr_t address, size_t length, int protection, int flags, int fd, off_t offset, int& outErrno) {
	// XXX: not sure if we want to force all allocations in 32-bit processes to be in the 32-bit address space.
	//      for now, we leave it up to the caller.
#if 0
	auto process = _process.lock();

	if (!process) {
		throw std::runtime_error("Cannot perform mmap without valid process");
	}

	if (process->architecture() == Process::Architecture::i386 || process->architecture() == Process::Architecture::ARM32) {
		flags |= MAP_32BIT;
	}
#endif

	Message callMessage(sizeof(dserver_s2c_call_mmap_t), (fd < 0) ? 0 : 1);
	auto call = reinterpret_cast<dserver_s2c_call_mmap_t*>(callMessage.data().data());

	call->header.call_number = dserver_callnum_s2c;
	call->header.s2c_number = dserver_s2c_msgnum_mmap;
	call->address = address;
	call->length = length;
	call->protection = protection;
	call->flags = flags;
	call->fd = (fd < 0) ? -1 : 0;
	call->offset = offset;

	if (fd >= 0) {
		auto dupfd = dup(fd);
		if (dupfd < 0) {
			outErrno = errno;
			return (uintptr_t)MAP_FAILED;
		}
		callMessage.pushDescriptor(dupfd);
	}

	s2cLog.debug() << "Performing _mmap with address=" << call->address << ", length=" << call->length << ", protection=" << call->protection << ", flags=" << call->flags << ", fd=" << call->fd << " (" << fd << ")" << ", offset=" << call->offset << s2cLog.endLog;

	// if this call is abandoned, the mapping it makes is unmapped again, unless it replaces memory at a fixed address
	// (that range belongs to whoever asked for it, and a restarted call maps it again)
	// (fresh read-write anonymous memory placed by the client may be taken by a restarted call instead; see `_s2cReusableStaleMappings`)
	bool reusable = address == 0 && fd < 0 && protection == (PROT_READ | PROT_WRITE) && flags == (MAP_PRIVATE | MAP_ANONYMOUS);
	auto maybeReplyMessage = _s2cPerform(std::move(callMessage), dserver_s2c_msgnum_mmap, sizeof(dserver_s2c_reply_mmap_t), outErrno, (flags & MAP_FIXED) ? 0 : length, reusable);
	if (!maybeReplyMessage) {
		s2cLog.debug() << "_mmap call interrupted" << s2cLog.endLog;
		return (uintptr_t)MAP_FAILED;
	}

	auto replyMessage = std::move(*maybeReplyMessage);
	auto reply = reinterpret_cast<dserver_s2c_reply_mmap_t*>(replyMessage.data().data());

	s2cLog.debug() << "_mmap returned address=" << reply->address << ", errno_result=" << reply->errno_result << s2cLog.endLog;

	outErrno = reply->errno_result;
	if (reply->errno_result != 0) {
		// a 32-bit client reports its failed mmap as 0xffffffff, which is not MAP_FAILED for this 64-bit
		// comparison; the errno is the same for every client architecture
		return (uintptr_t)MAP_FAILED;
	}
	return reply->address;
};

int DarlingServer::Thread::_munmap(uintptr_t address, size_t length, int& outErrno) {
	Message callMessage(sizeof(dserver_s2c_call_munmap_t), 0);
	auto call = reinterpret_cast<dserver_s2c_call_munmap_t*>(callMessage.data().data());

	call->header.call_number = dserver_callnum_s2c;
	call->header.s2c_number = dserver_s2c_msgnum_munmap;
	call->address = address;
	call->length = length;

	s2cLog.debug() << "Performing _munmap with address=" << call->address << ", length=" << call->length << s2cLog.endLog;

	auto maybeReplyMessage = _s2cPerform(std::move(callMessage), dserver_s2c_msgnum_munmap, sizeof(dserver_s2c_reply_munmap_t), outErrno);
	if (!maybeReplyMessage) {
		s2cLog.debug() << "_munmap call interrupted" << s2cLog.endLog;
		return -1;
	}

	auto replyMessage = std::move(*maybeReplyMessage);
	auto reply = reinterpret_cast<dserver_s2c_reply_munmap_t*>(replyMessage.data().data());

	s2cLog.debug() << "_munmap returned return_value=" << reply->return_value << ", errno_result=" << reply->errno_result << s2cLog.endLog;

	outErrno = reply->errno_result;
	return reply->return_value;
};

int DarlingServer::Thread::_mprotect(uintptr_t address, size_t length, int protection, int& outErrno) {
	Message callMessage(sizeof(dserver_s2c_call_mprotect_t), 0);
	auto call = reinterpret_cast<dserver_s2c_call_mprotect_t*>(callMessage.data().data());

	call->header.call_number = dserver_callnum_s2c;
	call->header.s2c_number = dserver_s2c_msgnum_mprotect;
	call->address = address;
	call->length = length;
	call->protection = protection;

	s2cLog.debug() << "Performing _mprotect with address=" << call->address << ", length=" << call->length << ", protection=" << call->protection << s2cLog.endLog;

	auto maybeReplyMessage = _s2cPerform(std::move(callMessage), dserver_s2c_msgnum_mprotect, sizeof(dserver_s2c_reply_mprotect_t), outErrno);
	if (!maybeReplyMessage) {
		s2cLog.debug() << "_mprotect call interrupted" << s2cLog.endLog;
		return -1;
	}

	auto replyMessage = std::move(*maybeReplyMessage);
	auto reply = reinterpret_cast<dserver_s2c_reply_mprotect_t*>(replyMessage.data().data());

	s2cLog.debug() << "_mprotect returned return_value=" << reply->return_value << ", errno_result=" << reply->errno_result << s2cLog.endLog;

	outErrno = reply->errno_result;
	return reply->return_value;
};

int DarlingServer::Thread::_msync(uintptr_t address, size_t size, int sync_flags, int& outErrno) {
	Message callMessage(sizeof(dserver_s2c_call_msync_t), 0);
	auto call = reinterpret_cast<dserver_s2c_call_msync_t*>(callMessage.data().data());

	call->header.call_number = dserver_callnum_s2c;
	call->header.s2c_number = dserver_s2c_msgnum_msync;
	call->address = address;
	call->size = size;
	call->sync_flags = sync_flags;

	s2cLog.debug() << "Performing _msync with address=" << call->address << ", size=" << call->size << ", sync_flags=" << call->sync_flags << s2cLog.endLog;

	auto maybeReplyMessage = _s2cPerform(std::move(callMessage), dserver_s2c_msgnum_msync, sizeof(dserver_s2c_reply_msync_t), outErrno);
	if (!maybeReplyMessage) {
		s2cLog.debug() << "_msync call interrupted" << s2cLog.endLog;
		return -1;
	}

	auto replyMessage = std::move(*maybeReplyMessage);
	auto reply = reinterpret_cast<dserver_s2c_reply_msync_t*>(replyMessage.data().data());

	s2cLog.debug() << "_msync returned return_value=" << reply->return_value << ", errno_result=" << reply->errno_result << s2cLog.endLog;

	outErrno = reply->errno_result;
	return reply->return_value;
};

uintptr_t DarlingServer::Thread::allocatePages(size_t pageCount, int protection, uintptr_t addressHint, bool fixed, bool overwrite) {
	int err = 0;
	// As XNU, set no memory aside when mapping: pages are committed as they
	// are touched (see the BSD mmap() in libsystem_kernel; test:
	// mmap-large-anonymous.c in Darling's xnu tests).
	int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;
	if (fixed && overwrite) {
		flags |= MAP_FIXED;
	} else if (fixed) {
		flags |= MAP_FIXED_NOREPLACE;
	}
	auto result = _mmap(addressHint, pageCount * sysconf(_SC_PAGESIZE), protection, flags, -1, 0, err);
	if (result == (uintptr_t)MAP_FAILED) {
		throw std::system_error(err, std::generic_category(), "S2C mmap call failed");
	}
	return result;
};

void DarlingServer::Thread::freePages(uintptr_t address, size_t pageCount) {
	int err = 0;
	if (_munmap(address, pageCount * sysconf(_SC_PAGESIZE), err) < 0) {
		throw std::system_error(err, std::generic_category(), "S2C munmap call failed");
	}
};

uintptr_t DarlingServer::Thread::mapFile(int fd, size_t pageCount, int protection, uintptr_t addressHint, size_t pageOffset, bool fixed, bool overwrite, bool copyOnWrite) {
	int err = 0;
	int flags = copyOnWrite ? MAP_PRIVATE : MAP_SHARED;
	if (fixed && overwrite) {
		flags |= MAP_FIXED;
	} else if (fixed) {
		flags |= MAP_FIXED_NOREPLACE;
	}
	auto result = _mmap(addressHint, pageCount * sysconf(_SC_PAGESIZE), protection, flags, fd, pageOffset * sysconf(_SC_PAGESIZE), err);
	if (result == (uintptr_t)MAP_FAILED) {
		throw std::system_error(err, std::generic_category(), "S2C mmap call failed");
	}
	return result;
};

void DarlingServer::Thread::changeProtection(uintptr_t address, size_t pageCount, int protection) {
	int err = 0;
	if (_mprotect(address, pageCount * sysconf(_SC_PAGESIZE), protection, err) < 0) {
		throw std::system_error(err, std::generic_category(), "S2C mprotect call failed");
	}
};

void DarlingServer::Thread::syncMemory(uintptr_t address, size_t size, int sync_flags) {
	int err = 0;
	if (_msync(address, size, sync_flags, err) < 0) {
		throw std::system_error(err, std::generic_category(), "S2C msync call failed");
	}
};

void DarlingServer::Thread::waitUntilRunning() {
	std::shared_lock lock(_rwlock);
	_runningCondvar.wait(lock, [&]() {
		return _running;
	});
};

void DarlingServer::Thread::waitUntilNotRunning() {
	std::shared_lock lock(_rwlock);
	_runningCondvar.wait(lock, [&]() {
		return !_running;
	});
};

void DarlingServer::Thread::_deferLocked(bool wait, std::unique_lock<std::shared_mutex>& lock) {
	if (_deferralState == DeferralState::NotDeferred) {
		_deferralState = DeferralState::DeferredNotPending;
	}

	if (wait) {
		_runningCondvar.wait(lock, [&]() {
			return !_running;
		});
	}
};

void DarlingServer::Thread::defer(bool wait) {
	std::unique_lock lock(_rwlock);
	_deferLocked(wait, lock);
};

void DarlingServer::Thread::_undeferLocked(std::unique_lock<std::shared_mutex>& lock) {
	DeferralState previousDeferralState;

	previousDeferralState = _deferralState;
	_deferralState = DeferralState::NotDeferred;

	if (previousDeferralState == DeferralState::DeferredPending) {
		Server::sharedInstance().scheduleThread(shared_from_this());
	}
};

void DarlingServer::Thread::undefer() {
	std::unique_lock lock(_rwlock);
	_undeferLocked(lock);
};

uint32_t* DarlingServer::Thread::bsdReturnValuePointer() {
	return &_bsdReturnValue;
};

void DarlingServer::Thread::logToStream(Log::Stream& stream) const {
	stream << "[T:" << _tid << "(" << _nstid << ")]";
};

void DarlingServer::Thread::pushCallReply(std::shared_ptr<Call> expectedCall, Message&& reply) {
	// the call is done, so the thread is about to return to user space.
	// this must happen before the reply is sent (or the thread could be marked again in user space before we clear the abort)
	// and without `_rwlock` held (the thread lock is taken before `_rwlock` elsewhere).
	// the duct-taped thread cannot be released while the call is still active.
	if (expectedCall && _dtapeThread) {
		dtape_thread_returning_to_user(_dtapeThread);
	}

	std::optional<Message> toSend = std::nullopt;
	std::unique_lock lock(_rwlock);

	if (expectedCall && expectedCall->armingRefused()) {
		// This Call never owned a slot. Publish its reply on its own route and leave the
		// active, pending and interrupt slots untouched; trying to deactivate one would throw
		// and terminate the server while replying to the refused call.
		lock.unlock();
		expectedCall->publishFinalReply(std::move(reply));
		return;
	}

	if (expectedCall) {
		_deactivateCallLocked(expectedCall);
	}

	if (expectedCall && expectedCall->rpcRingReply()) {
		auto lane = expectedCall->rpcRingReply();
		// These calls require the client to block signals until completion.
		// the one send-shaped call left under `_rwlock`: it goes to the lane's ring and socket, not through
		// `MessageQueue`, so it cannot run a message's failure callback and cannot re-enter this lock
		if (!_dead && !_interruptedForSignal && !_deferReplyForS2C && lane == _rpcRingLane) {
			lane->publish(std::move(reply));
		} else {
			lane->shutDown();
		}
		return;
	}

	if (_interruptedForSignal) {
		_interrupts.top().savedReplies.push_back(std::move(reply));
	} else if (_deferReplyForS2C) {
		_deferredReply = std::move(reply);
	} else if (!_dead) {
		toSend = std::move(reply);
	}

	// not under `_rwlock`: a send can run a message's failure callback, which takes it
	lock.unlock();
	// `_dead` was read before the unlock, so re-check it: the client socket of a thread that died in between is gone
	if (toSend && !isDead()) {
		Server::sharedInstance().sendMessage(std::move(*toSend));
	}
};

bool DarlingServer::Thread::getStats(uint64_t& userTimeNs, uint64_t& systemTimeNs) const {
	auto process = this->process();
	if (!process || isDead()) {
		return false;
	}

	// the threads of the kernel task are not threads of Linux, so Linux has no times for them
	// (the CPU time of the server is accounted to the task, see Process::cpuTimes())
	if (process == Process::kernelProcess()) {
		userTimeNs = 0;
		systemTimeNs = 0;
		return true;
	}

	std::string base = "/proc/" + std::to_string(process->id()) + "/task/" + std::to_string(id());
	std::string line;

	{
		std::ifstream file(base + "/stat");
		if (!std::getline(file, line)) {
			return false;
		}
	}

	// the command name is parenthesized and may itself contain spaces and parentheses, so parse after the last ')'.
	// the fields after it start with the state (field 3); utime and stime are fields 14 and 15, in clock ticks.
	auto endOfComm = line.rfind(')');
	if (endOfComm == std::string::npos) {
		return false;
	}

	std::istringstream fields(line.substr(endOfComm + 1));
	std::string field;
	unsigned long long utime = 0;
	unsigned long long stime = 0;
	for (int index = 3; index <= 15; ++index) {
		if (!(fields >> field)) {
			return false;
		}
		if (index == 14) {
			utime = std::strtoull(field.c_str(), nullptr, 10);
		} else if (index == 15) {
			stime = std::strtoull(field.c_str(), nullptr, 10);
		}
	}

	long ticksPerSecond = sysconf(_SC_CLK_TCK);
	if (ticksPerSecond <= 0) {
		ticksPerSecond = 100;
	}
	userTimeNs = utime * (1000000000ULL / ticksPerSecond);
	systemTimeNs = stime * (1000000000ULL / ticksPerSecond);

	return true;
};

bool DarlingServer::Thread::getCpuTime(uint64_t& timeNs) const {
	auto process = this->process();
	if (process && !isDead() && process != Process::kernelProcess()) {
		timeNs = _cpuTime.read(process->id(), id());
		if (timeNs != 0) {
			return true;
		}
	}

	uint64_t userTimeNs;
	uint64_t systemTimeNs;
	if (!getStats(userTimeNs, systemTimeNs)) {
		return false;
	}
	timeNs = userTimeNs + systemTimeNs;
	return true;
};

DarlingServer::Thread::RunState DarlingServer::Thread::getRunState() const {
	auto process = this->process();
	if (!process || isDead()) {
		return RunState::Dead;
	}

	// the threads of the kernel task are not threads of Linux: they run when the server has work for them
	if (process == Process::kernelProcess()) {
		return RunState::Interruptible;
	}

	std::ifstream file("/proc/" + std::to_string(process->id()) + "/task/" + std::to_string(id()) + "/stat");
	std::string line;
	if (!std::getline(file, line)) {
		return RunState::Dead;
	}

	auto endOfComm = line.find(')');
	if (endOfComm == std::string::npos) {
		return RunState::Dead;
	}

	if (line.size() <= endOfComm + 2) {
		return RunState::Dead;
	}

	switch (line[endOfComm + 2]) {
		case 'R':
			return RunState::Running;
		case 'S':
			return RunState::Interruptible;
		case 'D':
			return RunState::Uninterruptible;
		case 'T':
			return RunState::Stopped;
		default:
			return RunState::Dead;
	}
};

void DarlingServer::Thread::waitWhileUserSuspended(dserver_rpc_architecture_t callerArchitecture, uintptr_t threadStateAddress, uintptr_t floatStateAddress) {
	try {
		loadStateFromUser(callerArchitecture, threadStateAddress, floatStateAddress);
	} catch (std::system_error e) {
		// the process was killed between its suspension signal and this call (SIGKILL of a task-suspended app):
		// the read fails. Uncaught, this aborted darlingserver and took the whole container down.
		threadLog.warning() << *this << ": failed to load state from user in waitWhileUserSuspended: " << e.code() << " (" << e.what() << ")" << threadLog.endLog;
		return;
	}
	dtape_thread_wait_while_user_suspended(_dtapeThread);
	try {
		saveStateToUser(callerArchitecture, threadStateAddress, floatStateAddress);
	} catch (std::system_error e) {
		// if we fail to save the state back to the process, that likely means the process died or was killed while waiting.
		// it's nothing to worry about. just log it and move on.
		threadLog.warning() << *this << ": failed to save state back to user in waitWhileUserSuspended: " << e.code() << " (" << e.what() << ")" << threadLog.endLog;
	}
};

void DarlingServer::Thread::sendSignal(int signal) const {
	if (isDead()) {
		return;
	}
	if (_process) {
		if (syscall(SYS_tgkill, _process->id(), id(), signal) < 0) {
			int code = errno;
			throw std::system_error(code, std::generic_category());
		}
	} else {
		throw std::system_error(ESRCH, std::generic_category());
	}
};

int DarlingServer::Thread::setHardwareBreakpoints(const dtape_hw_breakpoint_t breakpoints[DTAPE_HW_BREAKPOINT_COUNT]) {
	bool any = false;
	for (size_t i = 0; i < DTAPE_HW_BREAKPOINT_COUNT; ++i) {
		any = any || breakpoints[i].enabled;
	}
	if (!any) {
		// clearing needs no event, and works also where events cannot be opened
		_hwBreakpoints.clear();
		return 0;
	}
	if (_tid < 0 || isDead()) {
		return -ESRCH;
	}
	int result = _hwBreakpoints.set(_tid, breakpoints);
	if (result < 0) {
		threadLog.error() << *this << ": cannot arm hardware breakpoints (watchpoints): " << HardwareBreakpoints::explainFailure(-result) << threadLog.endLog;
	}
	return result;
};

void DarlingServer::Thread::clearHardwareBreakpoints() {
	_hwBreakpoints.clear();
};

void DarlingServer::Thread::jumpToResume(void* stack, size_t stackSize) {
#if DSERVER_ASAN
	__sanitizer_start_switch_fiber(&_asanOldFakeStack, stack, stackSize);
#endif
	setcontext(&_resumeContext);
	__builtin_unreachable();
};

dtape_spawn_port_actions_t* DarlingServer::Thread::_takeSpawnPortsLocked() {
	auto* actions = _spawnPorts ? _spawnPorts->actions : nullptr;
	_spawnPorts.reset();
	return actions;
};

void DarlingServer::Thread::notifyDead() {
	bool canRelease = false;
	dtape_spawn_port_actions_t* spawnPorts;
	dtape_thread_t* dtapeThread;

	{
		std::unique_lock lock(_rwlock);
		if (_dead) {
			return;
		}

		threadLog.info() << *this << ": thread dying" << threadLog.endLog;
		_dead = true;
		spawnPorts = _takeSpawnPortsLocked();

		// once the lock is released, a worker that finishes the active call releases the duct-taped thread, so it needs
		// a reference of our own
		dtapeThread = _dtapeThread;
		dtape_thread_retain(dtapeThread);

		// the thread's TSD may be unmapped from now on
		_cancelMarkedAddress = 0;

		if (!_activeCall) {
			// if we have no active call, we won't ever need to run again,
			// so set `_terminating` to make sure that doesn't happen
			_terminating = true;
			canRelease = true;
		}
	}

	dropRpcRingLane();

	// keep ourselves alive until the duct-taped context is done
	_selfReference = shared_from_this();

	dtape_thread_dying(dtapeThread);

	// S2C calls other threads wait for on this one are never answered now
	// dtape_thread_release needs a microthread context
	kernelAsync([self = shared_from_this(), spawnPorts, dtapeThread]() {
		self->_s2cWakeForDeath();
		dtape_spawn_port_actions_destroy(spawnPorts);
		dtape_thread_release(dtapeThread);
	});

	if (canRelease) {
		_scheduleRelease();
	} else {
		resume();
	}

	threadRegistry().unregisterEntry(shared_from_this());
};

dtape_thread_t* DarlingServer::Thread::retainDuctTapeThread() {
	std::shared_lock lock(_rwlock);
	if (_dead || !_dtapeThread) {
		return nullptr;
	}
	dtape_thread_retain(_dtapeThread);
	return _dtapeThread;
};

bool DarlingServer::Thread::fillMachPortChannel(dtape_kqchan_mach_port_t* channel,
		dserver_kqchan_reply_mach_port_read_t* reply, uint64_t buffer, uint64_t bufferSize, bool stackData) {
	std::unique_ptr<dtape_thread_t, decltype(&dtape_thread_release)> requester(
		retainDuctTapeThread(), dtape_thread_release);
	if (!requester) {
		return false;
	}

	auto worker = currentThread();
	struct RestoreMemoryTarget {
		std::shared_ptr<Thread>& target;
		std::shared_ptr<Thread> previous;
		~RestoreMemoryTarget() { target = std::move(previous); }
	} restore{ worker->_channelMemoryTarget,
		std::exchange(worker->_channelMemoryTarget, shared_from_this()) };

	return dtape_kqchan_mach_port_fill(channel, requester.get(), reply, buffer, bufferSize, stackData);
};

bool DarlingServer::Thread::isDead() const {
	std::shared_lock lock(_rwlock);
	return _dead;
};

void DarlingServer::Thread::describeState(std::ostream& out) const {
	// identity fields never change after construction, so they need no lock
	out << "thread tid=" << _tid << " nsid=" << _nstid;
	// a copy, like `process()` returns, so this does not depend on the member's lifetime
	if (auto process = _process) {
		out << " pid=" << process->id();
	}

	// the thread whose lock is held by a stuck microthread is the one this must show, so never wait for it
	std::shared_lock lock(_rwlock, std::try_to_lock);
	if (!lock.owns_lock()) {
		out << ": state unavailable (lock held)";
		return;
	}

	// members are read directly: `activeCall()` and `pendingCall()` take `_rwlock` again, and so does anything richer
	// than `Process::id()` on the process (its own lock may be held by the stuck microthread)
	auto describeCall = [&](const char* name, const std::shared_ptr<Call>& call) {
		if (call) {
			out << " " << name << "=" << Call::callNumberToString(call->number()) << "(" << static_cast<unsigned int>(call->number()) << ")";
		} else {
			out << " " << name << "=none";
		}
	};

	out << ": dead=" << _dead;
	describeCall("activeCall", _activeCall);
	if (_activeCall) {
		out << " activeCallAgeMs=" << (Server::monotonicNs() - _activeCallSinceNs) / 1000000;
	}
	describeCall("pendingCall", _pendingCall);
	out << " deferReplyForS2C=" << _deferReplyForS2C;
	out << " deferredReply=" << _deferredReply.has_value();
	out << " s2cReply=" << _s2cReply.has_value();
	out << " s2cCallInFlight=" << _s2cCallInFlight;
	out << " s2cStaleCalls=" << _s2cStaleCalls.size();
	out << " s2cInterruptAbandoned=" << _s2cInterruptAbandoned;
	out << " s2cPins=" << _s2cPins;
	out << " interruptedForSignal=" << _interruptedForSignal;
	out << " interrupts=" << _interrupts.size();
	if (!_interrupts.empty()) {
		const auto& top = _interrupts.top();
		out << " topSignal=" << top.signal;
		describeCall("interruptedCall", top.interruptedCall);
		if (top.interruptedCall) {
			out << " interruptedCallAgeMs=" << (Server::monotonicNs() - top.interruptedCallSinceNs) / 1000000;
		}
		out << " topSavedReplies=" << top.savedReplies.size();
	}
	out << " pendingSavedReplies=" << _pendingSavedReplies.size();
	out << " addressEmpty=" << _address.isEmpty();
	out << " rpcRingLane=" << !!_rpcRingLane;
};

void DarlingServer::Thread::_dispose() {
	threadLog.debug() << *this << ": dispose thread context" << threadLog.endLog;
	_selfReference = nullptr;
};

void DarlingServer::Thread::_scheduleRelease() {
	// schedule the duct-taped thread to be released
	// dtape_thread_release needs a microthread context, so we call it within a kernel microthread
	threadLog.debug() << *this << ": scheduling release" << threadLog.endLog;
	kernelAsync([self = shared_from_this()]() {
		// S2C calls that still wait on this thread were woken by its death (`notifyDead()`); the last of them to leave
		// destroys the semaphores
		self->_s2cRetire();
		std::unique_lock lock(self->_rwlock);
		auto thread = std::exchange(self->_dtapeThread, nullptr);
		lock.unlock();
		dtape_thread_release(thread);
	});
};

void DarlingServer::Thread::_handleInterruptEnterForCurrentThread(bool transparent) {
	// FIXME: this currently does not work properly if the thread was suspended waiting for a lock
	Thread* self = currentThread().get();
	auto& interrupt = self->_interrupts.top();

	{
		std::unique_lock lock(self->_rwlock);

		// replies the client pushed back before this interrupt was entered were sent before anything saved since
		auto& savedReplies = interrupt.savedReplies;
		while (!self->_pendingSavedReplies.empty()) {
			savedReplies.push_front(std::move(self->_pendingSavedReplies.back()));
			self->_pendingSavedReplies.pop_back();
		}

		self->_interruptedForSignal = true;

		interrupt.continuation = std::exchange(self->_interruptedContinuation, nullptr);
	}

	dtape_thread_sigexc_enter(self->_dtapeThread, transparent);

	self->_didSyscallReturnDuringInterrupt = false;
	getcontext(&self->_syscallReturnHereDuringInterrupt);

	if (!self->_didSyscallReturnDuringInterrupt) {
		if (interrupt.continuation) {
			interrupt.continuation();
		} else if (interrupt.interruptedCall) {
			self->_handlingInterruptedCall = true;
			self->_pendingCallOverride = true;
			self->jumpToResume(interrupt.savedStack.base, interrupt.savedStack.size);
		}
	} else if (self->_handlingInterruptedCall) {
#if DSERVER_ASAN
		const void* dummy;
		size_t dummy2;
		__sanitizer_finish_switch_fiber(nullptr, &dummy, &dummy2);
#endif

		self->_handlingInterruptedCall = false;
		self->_pendingCallOverride = false;
	}

	interrupt.continuation = nullptr;

	{
		std::unique_lock lock(self->_rwlock);

		if (interrupt.savedStack.isValid()) {
			stackPool.free(interrupt.savedStack);
		}
		interrupt.savedContinuation = nullptr;

		self->_interruptedForSignal = false;
		interrupt.interruptedCall = nullptr;
	}

	dtape_thread_sigexc_enter2(self->_dtapeThread);
};
