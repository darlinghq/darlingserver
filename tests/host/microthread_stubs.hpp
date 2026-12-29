// Only the surrounding services are stand-ins. The scheduler, continuation,
// suspend and return functions are compiled verbatim from src/thread.cpp.
#pragma once
#include <cassert>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <queue>
#include <shared_mutex>
#include <stack>
#include <stdexcept>
#include <thread>
#include <sys/types.h>
#include <ucontext.h>
#include <utility>

inline void check(bool ok, const char* message) {
	if (!ok) {
		std::fprintf(stderr, "FAIL %s\n", message);
		std::_Exit(1);
	}
}

struct libsimple_lock_t {
	pthread_t owner{};
	unsigned unlocks = 0;
	std::function<void()> afterUnlock;
	std::mutex mutex;
	std::condition_variable cv;
	bool held = false;
};
#define LIBSIMPLE_LOCK_INITIALIZER {}
inline void libsimple_lock_lock(libsimple_lock_t* lock) {
	std::unique_lock guard(lock->mutex);
	lock->cv.wait(guard, [&] { return !lock->held; });
	lock->held = true;
	lock->owner = pthread_self();
}
inline void libsimple_lock_unlock(libsimple_lock_t* lock) {
	check(pthread_equal(lock->owner, pthread_self()), "suspension lock is released by its host");
	++lock->unlocks;
	{
		std::lock_guard guard(lock->mutex);
		lock->held = false;
	}
	lock->cv.notify_one();
	if (lock->afterUnlock)
		lock->afterUnlock();
}

namespace DarlingServer {
struct Log {
	int endLog = 0;
	Log& debug() { return *this; }
	Log& warning() { return *this; }
	Log& error() { return *this; }
	Log& info() { return *this; }
	template<class T> Log& operator<<(const T&) { return *this; }
};
struct StackPool {
	struct Stack {
		char* base = nullptr;
		size_t size = 0;
		bool isValid() const { return base != nullptr; }
	};
	void allocate(Stack& stack) { stack = {new char[65536], 65536}; }
	// a freed stack is poisoned and kept, so that a use after free reads garbage rather than a later call's frame
	void free(Stack& stack) { std::memset(stack.base, 0xa5, stack.size); stack = {}; }
};
struct Call {
	enum class Number { Other, InterruptEnter };
	Number kind = Number::Other;
	std::function<void()> body;
	int reply = -1;
	Number number() const { return kind; }
	void processCall() { body(); }
	bool isXNUTrap() const { return true; }
	bool isBSDTrap() const { return false; }
	void sendBSDReply(int, unsigned) { std::abort(); }
	void sendBasicReply(int code) { reply = code; }
	void markArmingRefused() {}
};
// a stand-in process: a thread whose call throws has its process ended, and the host tests have none of their own
struct Process {
	pid_t id() const { return 0; }
	static std::shared_ptr<Process> kernelProcess() { static auto kernel = std::make_shared<Process>(); return kernel; }
};
struct Thread: std::enable_shared_from_this<Thread> {
	enum class DeferralState { NotDeferred, DeferredNotPending, DeferredPending };
	struct InterruptContext {
		StackPool::Stack savedStack;
		std::function<void()> savedContinuation;
		std::function<void()> continuation;
		std::deque<int> savedReplies;
		std::shared_ptr<Call> interruptedCall;
		uint64_t interruptedCallSinceNs = 0;
	};
	int _tid = 1, _nstid = 1;
	std::shared_mutex _rwlock;
	StackPool::Stack _stack;
	ucontext_t _resumeContext{}, _topContext{}, _syscallReturnHereDuringInterrupt{};
	std::function<void()> _continuationCallback, _currentContinuation;
	std::function<void()> _interruptedContinuation;
	libsimple_lock_t* _unlockMeWhenSuspending = nullptr;
	bool _suspended = false, _running = false, _rerunRequested = false, _terminating = false, _dead = false;
	bool _pendingCallOverride = false, _handlingInterruptedCall = false, _runPendingCallAfterOverride = false;
	bool _didSyscallReturnDuringInterrupt = false, _interruptedForSignal = false;
	unsigned _bsdReturnValue = 0;
	std::shared_ptr<Call> _pendingCall, _activeCall;
	uint64_t _activeCallSinceNs = 0;
	std::queue<std::shared_ptr<Call>> _pendingInterrupts;
	std::stack<InterruptContext> _interrupts;
	std::deque<int> _pendingSavedReplies;
	std::condition_variable_any _runningCondvar;
	DeferralState _deferralState = DeferralState::NotDeferred;
	void* _dtapeThread = this;
	pthread_t host{};
	std::function<void()> onExit;
	static StackPool stackPool;
	static std::shared_ptr<Thread> currentThread();
	static void microthreadWorker();
	static void microthreadContinuation();
	static void syscallReturn(int code);
	static void _handleInterruptEnterForCurrentThread(bool transparent);
	void doWork();
	void suspend(std::function<void()> continuation = nullptr, libsimple_lock_t* unlock = nullptr);
	void setupKernelThread(std::function<void()> continuation);
	void jumpToResume(void*, size_t);
	std::shared_ptr<Process> process() const { return Process::kernelProcess(); }
	void makePendingCallActive() { _activeCall = std::move(_pendingCall); }
	void resume();
	static void runBlocking(std::function<void()> fn);
#ifdef MICROTHREAD_DEATH
	// thread_death_test.cpp: notifyDead() and _scheduleRelease() are the ones of src/thread.cpp
	std::shared_ptr<Thread> _selfReference;
	uint64_t _cancelMarkedAddress = 0;
	void notifyDead();
	void _scheduleRelease();
	void _dispose() { _selfReference = nullptr; }
	void _s2cWakeForDeath() {}
	void _s2cRetire() {}
	dtape_spawn_port_actions_t* _takeSpawnPortsLocked() { return nullptr; }
	void dropRpcRingLane();
	static void kernelAsync(std::function<void()> fn);
#else
	void notifyDead() { std::abort(); }
	void _scheduleRelease() { std::abort(); }
#endif
};
struct Server {
	// tests that resume microthreads set this; the others never schedule one
	std::function<void(std::shared_ptr<Thread>)> scheduler;
	static Server& sharedInstance() { static Server server; return server; }
	void scheduleThread(std::shared_ptr<Thread> thread) {
		check(!!scheduler, "a thread is scheduled only where the test expects it");
		scheduler(std::move(thread));
	}
};
}

inline void dtape_thread_entering(void* context) {
	static_cast<DarlingServer::Thread*>(context)->host = pthread_self();
}
inline void dtape_thread_exiting(void* context) {
	auto* thread = static_cast<DarlingServer::Thread*>(context);
	check(pthread_equal(thread->host, pthread_self()),
		"doWork returns to the host that entered it");
	if (thread->onExit)
		thread->onExit();
}
inline void dtape_thread_sigexc_enter(void*, bool) {}
inline void dtape_thread_sigexc_enter2(void*) {}
inline DarlingServer::StackPool DarlingServer::Thread::stackPool;
inline DarlingServer::Log threadLog, microthreadLog;
