// A call that has to do blocking host work (reading big procfs files, for instance) hands that work to
// Thread::runBlocking(). The microthread of the call is suspended until the work is done, so the server's call
// loop goes on with the calls of other threads meanwhile instead of waiting for it.
//
// Thread::runBlocking(), the scheduler, suspension and resumption are compiled verbatim from src/thread.cpp
// (tests/host/microthread-inc.sh plus tests/host/extract-static.sh), and the work queue is the real
// internal-include/darlingserver/workers.hpp. The calls and the server are stand-ins: the server's main loop is
// modelled by one thread that runs each call inline when the queue is idle, as Server::start() does.
//
// Without an argument, checks that fast calls that arrive while a slow call does 400 ms of blocking work are not
// held up by it, that results and exceptions come back to the caller, and that a signal (an interrupt_enter)
// handled while the work runs leaves the call to finish afterwards, and that work which can't finish does not hold
// up the blocking work of other calls. With `bench [seconds [calls]]`, it also
// measures the latency of fast calls arriving every millisecond during a slow call of that many seconds
// (default 5), once with the work done right in the call (the old behaviour) and once through runBlocking().
#define DSERVER_ASAN 0
#include <darlingserver/workers.hpp>
#include "microthread_stubs.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <system_error>
#include <vector>
#include MICROTHREAD_INC

using DarlingServer::Call;
using DarlingServer::Thread;
using Clock = std::chrono::steady_clock;

static DarlingServer::WorkQueue<std::shared_ptr<Thread>>& callQueue() {
	static DarlingServer::WorkQueue<std::shared_ptr<Thread>> queue([](std::shared_ptr<Thread> thread) {
		thread->doWork();
	});
	return queue;
}

// what the main loop does with a call it has just received
static void dispatch(std::shared_ptr<Thread> thread) {
	if (!callQueue().tryRunInline(thread))
		callQueue().push(std::move(thread));
}

static std::shared_ptr<Thread> threadWithCall(std::function<void()> body) {
	auto thread = std::make_shared<Thread>();
	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->body = std::move(body);
	return thread;
}

static bool waitFor(const std::function<bool()>& condition, std::chrono::milliseconds limit) {
	auto deadline = Clock::now() + limit;
	while (!condition()) {
		if (Clock::now() > deadline)
			return false;
		std::this_thread::sleep_for(std::chrono::microseconds(200));
	}
	return true;
}

struct Latencies {
	std::vector<double> ms;
	double percentile(double p) const {
		std::vector<double> sorted = ms;
		std::sort(sorted.begin(), sorted.end());
		return sorted[std::min(sorted.size() - 1, static_cast<size_t>(p / 100.0 * sorted.size()))];
	}
};

// one slow call doing `slow` of blocking work, then `count` fast calls arriving `spacing` apart, all through the
// main loop stand-in; returns how long each fast call took from its arrival to its completion
static Latencies runLoad(bool offload, std::chrono::milliseconds slow, size_t count, std::chrono::microseconds spacing) {
	std::atomic<bool> slowDone = false;
	auto work = [slow] { std::this_thread::sleep_for(slow); };
	auto slowThread = threadWithCall([&] {
		if (offload)
			Thread::runBlocking(work);
		else
			work();
		slowDone = true;
	});

	std::vector<std::atomic<int64_t>> finished(count);
	std::vector<Clock::time_point> arrival(count);
	std::vector<std::shared_ptr<Thread>> fast;
	for (size_t i = 0; i < count; ++i) {
		finished[i] = -1;
		fast.push_back(threadWithCall([&finished, i] {
			finished[i] = Clock::now().time_since_epoch().count();
		}));
	}

	auto start = Clock::now();
	dispatch(slowThread);
	for (size_t i = 0; i < count; ++i) {
		arrival[i] = start + spacing * (i + 1);
		std::this_thread::sleep_until(arrival[i]);
		dispatch(fast[i]);
	}

	check(waitFor([&] { return slowDone.load(); }, slow + std::chrono::seconds(10)), "the slow call completes");
	check(waitFor([&] {
		return std::all_of(finished.begin(), finished.end(), [](const auto& t) { return t.load() >= 0; });
	}, std::chrono::seconds(10)), "every fast call completes");

	Latencies result;
	for (size_t i = 0; i < count; ++i) {
		auto done = Clock::time_point(Clock::duration(finished[i].load()));
		result.ms.push_back(std::chrono::duration<double, std::milli>(done - arrival[i]).count());
	}
	return result;
}

static void report(const char* label, const Latencies& latencies) {
	std::printf("%-28s calls %zu  p50 %8.3f ms  p90 %8.3f ms  p99 %8.3f ms  max %8.3f ms\n", label, latencies.ms.size(),
		latencies.percentile(50), latencies.percentile(90), latencies.percentile(99), latencies.percentile(100));
}

static void checkFastCallsGoOn() {
	auto latencies = runLoad(true, std::chrono::milliseconds(400), 100, std::chrono::microseconds(2000));
	report("runBlocking, 400 ms slow", latencies);
	// arrivals span 200 ms, all inside the slow call; a scheduler that waits for the slow call makes the
	// first of them wait about 400 ms
	check(latencies.percentile(100) < 100, "fast calls are not held up by the blocking work");
	std::puts("PASS fast calls go on while blocking work runs");
}

static void checkResults() {
	std::atomic<bool> done = false;
	int value = 0;
	bool caught = false;
	bool sameThread = false;
	auto thread = threadWithCall([&] {
		auto self = Thread::currentThread();
		Thread::runBlocking([&] { value = 42; });
		try {
			Thread::runBlocking([] { throw std::system_error(EFAULT, std::generic_category()); });
		} catch (const std::system_error& e) {
			caught = e.code().value() == EFAULT;
		}
		sameThread = Thread::currentThread() == self;
		done = true;
	});
	dispatch(thread);
	check(waitFor([&] { return done.load(); }, std::chrono::seconds(5)), "a call with blocking work completes");
	check(value == 42, "the work's result is there when runBlocking() returns");
	check(caught, "an exception of the work is rethrown in the call");
	check(sameThread, "the call is still its own microthread afterwards");

	// outside a microthread (e.g. on the main loop before any call runs), the work just runs
	bool ran = false;
	Thread::runBlocking([&] { ran = true; });
	check(ran, "runBlocking() outside a microthread runs the work in place");
	std::puts("PASS results and exceptions come back");
}

// A signal arrives while the call waits for its blocking work: interrupt_enter runs on the thread, resumes the
// interrupted call (which goes back to waiting), and both finish once the work is done.
static void checkInterruptWhileBlocked() {
	std::mutex mutex;
	std::condition_variable cv;
	bool workEntered = false, releaseWork = false;
	std::atomic<bool> callDone = false, interruptDone = false;

	auto thread = threadWithCall([&] {
		Thread::runBlocking([&] {
			std::unique_lock lock(mutex);
			workEntered = true;
			cv.notify_all();
			cv.wait(lock, [&] { return releaseWork; });
		});
		callDone = true;
		Thread::syscallReturn(7);
	});
	auto call = thread->_pendingCall;
	dispatch(thread);

	{
		std::unique_lock lock(mutex);
		check(cv.wait_for(lock, std::chrono::seconds(5), [&] { return workEntered; }), "the blocking work starts");
	}
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the call is suspended while its work runs");

	auto interrupt = std::make_shared<Call>();
	interrupt->kind = Call::Number::InterruptEnter;
	interrupt->body = [&] {
		Thread::_handleInterruptEnterForCurrentThread(false);
		interruptDone = true;
	};
	{
		std::unique_lock lock(thread->_rwlock);
		thread->_pendingCall = interrupt;
	}
	dispatch(thread);
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return thread->_handlingInterruptedCall && thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the interrupted call goes back to waiting for its work");
	check(!callDone && !interruptDone, "neither finishes before the work does");

	{
		std::lock_guard lock(mutex);
		releaseWork = true;
	}
	cv.notify_all();
	check(waitFor([&] { return callDone && interruptDone; }, std::chrono::seconds(5)),
		"the call and then the interrupt finish once the work is done");
	check(call->reply == 7, "the interrupted call sends its reply");
	std::puts("PASS a signal while blocked leaves the call to finish");
}

// A new call can replace a call that is suspended in runBlocking() (the suspended call can never resume then): the
// scheduler discards the old call's stack. The work, still running, must not touch that stack when it finishes.
static void checkDiscardedStack() {
	std::mutex mutex;
	std::condition_variable cv;
	bool workEntered = false, releaseWork = false;
	std::atomic<bool> workFinished = false, newCallDone = false, oldCallResumed = false;
	auto token = std::make_shared<int>(1);
	std::weak_ptr<int> captured = token;

	auto thread = threadWithCall([&] {
		Thread::runBlocking([&, token] {
			std::unique_lock lock(mutex);
			workEntered = true;
			cv.notify_all();
			cv.wait(lock, [&] { return releaseWork; });
			workFinished = true;
		});
		oldCallResumed = true;
	});
	dispatch(thread);
	token.reset();
	{
		std::unique_lock lock(mutex);
		check(cv.wait_for(lock, std::chrono::seconds(5), [&] { return workEntered; }), "the blocking work starts");
	}
	check(waitFor([&] {
		std::shared_lock lock(thread->_rwlock);
		return thread->_suspended && !thread->_running;
	}, std::chrono::seconds(5)), "the call is suspended while its work runs");

	auto newCall = std::make_shared<Call>();
	newCall->body = [&] { newCallDone = true; };
	{
		std::unique_lock lock(thread->_rwlock);
		thread->_pendingCall = newCall;
	}
	dispatch(thread);
	check(waitFor([&] { return newCallDone.load(); }, std::chrono::seconds(5)), "the new call runs");

	{
		std::lock_guard lock(mutex);
		releaseWork = true;
	}
	cv.notify_all();
	check(waitFor([&] { return workFinished.load(); }, std::chrono::seconds(5)), "the work finishes");

	// the blocking worker is not stuck on the discarded stack: later work still gets done
	std::atomic<bool> laterDone = false;
	dispatch(threadWithCall([&] {
		Thread::runBlocking([] {});
		laterDone = true;
	}));
	check(waitFor([&] { return laterDone.load(); }, std::chrono::seconds(5)), "blocking work after a discarded stack completes");
	check(!oldCallResumed, "the replaced call never resumes");
	check(captured.expired(), "what the work captured is released although its call's stack was discarded");
	std::puts("PASS a discarded stack is not touched by its work");
}

// Blocking work that can't finish for now (a read from a file that a guest process serves, while that process waits
// for a call) must not hold up the blocking work of other calls, which that process may be waiting for.
static void checkStuckWorkLeavesOthers() {
	std::atomic<bool> release = false;
	std::atomic<bool> stuckEntered = false;
	std::atomic<bool> stuckDone = false;
	std::atomic<bool> otherDone = false;
	dispatch(threadWithCall([&] {
		Thread::runBlocking([&] {
			stuckEntered = true;
			waitFor([&] { return release.load(); }, std::chrono::seconds(30));
		});
		stuckDone = true;
	}));
	check(waitFor([&] { return stuckEntered.load(); }, std::chrono::seconds(5)), "the stuck work starts");

	dispatch(threadWithCall([&] {
		Thread::runBlocking([] {});
		otherDone = true;
	}));
	check(waitFor([&] { return otherDone.load(); }, std::chrono::seconds(2)),
		"another call's blocking work runs while earlier work is stuck");
	check(!stuckDone, "the stuck call is still waiting for its work");
	release = true;
	check(waitFor([&] { return stuckDone.load(); }, std::chrono::seconds(5)), "the stuck call finishes once released");
	std::puts("PASS stuck blocking work does not hold up other calls' work");
}

// with interrupts disabled, a microthread can't suspend: the work runs in place
static void checkInterruptsDisabled() {
	std::atomic<bool> done = false;
	bool inPlace = false;
	dispatch(threadWithCall([&] {
		auto host = std::this_thread::get_id();
		++interruptDisableCount;
		Thread::runBlocking([&] { inPlace = std::this_thread::get_id() == host; });
		--interruptDisableCount;
		done = true;
	}));
	check(waitFor([&] { return done.load(); }, std::chrono::seconds(5)), "the call completes");
	check(inPlace, "with interrupts disabled, the work runs on the call's host");
	std::puts("PASS runBlocking() with interrupts disabled runs in place");
}

int main(int argc, char** argv) {
	DarlingServer::Server::sharedInstance().scheduler = [](std::shared_ptr<Thread> thread) {
		callQueue().push(std::move(thread));
	};

	checkResults();
	checkFastCallsGoOn();
	checkInterruptWhileBlocked();
	checkDiscardedStack();
	checkStuckWorkLeavesOthers();
	checkInterruptsDisabled();

	if (argc > 1 && std::strcmp(argv[1], "bench") == 0) {
		long seconds = (argc > 2) ? std::stol(argv[2]) : 5;
		size_t calls = (argc > 3) ? std::stoul(argv[3]) : static_cast<size_t>(seconds) * 1000;
		std::printf("slow call: %ld s of blocking work; %zu fast calls arriving 1 ms apart\n", seconds, calls);
		report("work in the call (before)", runLoad(false, std::chrono::seconds(seconds), calls, std::chrono::microseconds(1000)));
		report("runBlocking (after)", runLoad(true, std::chrono::seconds(seconds), calls, std::chrono::microseconds(1000)));
	}
	return 0;
}
