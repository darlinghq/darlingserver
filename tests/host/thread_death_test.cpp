// Copyright (C) 2026 Darling contributors
//
// Thread::notifyDead() while a worker finishes the thread's active call: the worker releases the duct-taped thread as
// soon as notifyDead() has dropped the thread's lock, and notifyDead() still has to use it.
// Runs the real notifyDead(), _scheduleRelease(), resume() and doWork(), cut out of src/thread.cpp.
#ifdef DSERVER_ASAN
#undef DSERVER_ASAN
#endif
#define DSERVER_ASAN 0
#define MICROTHREAD_DEATH 1
#include <cstdint>
typedef void dtape_thread_t;
typedef void dtape_spawn_port_actions_t;
#include "microthread_stubs.hpp"

using DarlingServer::Call;
using DarlingServer::Thread;

static int references, dyingCalls, disposals;
static std::deque<std::function<void()>> kernelJobs;
static std::function<void()> afterUnlock;

static void dtape_thread_retain(dtape_thread_t* thread) {
	check(thread && references > 0, "the duct-taped thread is alive when it is retained");
	++references;
}
static void dtape_thread_release(dtape_thread_t* thread) {
	check(thread && references > 0, "the duct-taped thread is alive when it is released");
	if (--references == 0) {
		++disposals;
		static_cast<Thread*>(thread)->_dispose();
	}
}
static void dtape_thread_dying(dtape_thread_t* thread) {
	check(thread && references > 0, "the duct-taped thread is alive when it is told that it is dying");
	++dyingCalls;
}
static void dtape_spawn_port_actions_destroy(dtape_spawn_port_actions_t*) {}

struct Registry {
	void unregisterEntry(const std::shared_ptr<Thread>&) {}
};
static Registry& threadRegistry() { static Registry registry; return registry; }

void Thread::kernelAsync(std::function<void()> fn) { kernelJobs.push_back(std::move(fn)); }
// the first thing notifyDead() does without the lock
void Thread::dropRpcRingLane() {
	if (afterUnlock)
		std::exchange(afterUnlock, nullptr)();
}

#include MICROTHREAD_INC

static void runKernelJobs() {
	while (!kernelJobs.empty()) {
		auto job = std::move(kernelJobs.front());
		kernelJobs.pop_front();
		job();
	}
}

static std::shared_ptr<Thread> makeThread() {
	references = 1;
	dyingCalls = disposals = 0;
	return std::make_shared<Thread>();
}

static void checkGone(std::shared_ptr<Thread> thread, const char* message) {
	std::weak_ptr<Thread> weak = thread;
	runKernelJobs();
	check(dyingCalls == 1 && references == 0 && disposals == 1, "the duct-taped thread is told once and released once");
	thread = nullptr;
	check(weak.expired(), message);
}

int main() {
	// without an active call, notifyDead() schedules the release itself
	auto idle = makeThread();
	idle->notifyDead();
	idle->notifyDead();
	checkGone(std::move(idle), "an idle thread that died is freed");

	// the active call ends, and the kernel runner releases the thread, right after notifyDead() dropped the lock
	auto busy = makeThread();
	std::mutex mutex;
	std::condition_variable cv;
	bool running = false, finish = false;
	auto call = std::make_shared<Call>();
	busy->_pendingCall = call;
	call->body = [&] {
		std::unique_lock lock(mutex);
		running = true;
		cv.notify_all();
		cv.wait(lock, [&] { return finish; });
		busy->_activeCall = nullptr;
	};
	std::thread worker([&] { busy->doWork(); });
	{
		std::unique_lock lock(mutex);
		cv.wait(lock, [&] { return running; });
	}
	afterUnlock = [&] {
		{
			std::lock_guard lock(mutex);
			finish = true;
			cv.notify_all();
		}
		worker.join();
		check(!kernelJobs.empty(), "the worker schedules the release of the dead thread");
		runKernelJobs();
	};
	busy->notifyDead();
	checkGone(std::move(busy), "a thread whose call ended as it died is freed");
	std::puts("PASS thread_death");
}
