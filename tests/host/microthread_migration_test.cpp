#ifdef DSERVER_ASAN
#undef DSERVER_ASAN
#endif
// This test exercises optimized migration without ASan's separate fiber protocol.
#define DSERVER_ASAN 0
#include "microthread_stubs.hpp"
#include <atomic>
#include <chrono>
#include MICROTHREAD_INC

using DarlingServer::Call;
using DarlingServer::Server;
using DarlingServer::Thread;

class Gate {
	std::mutex mutex;
	std::condition_variable cv;
	bool ready = false;
public:
	void release() {
		std::lock_guard lock(mutex);
		ready = true;
		cv.notify_one();
	}
	void wait() {
		std::unique_lock lock(mutex);
		check(cv.wait_for(lock, std::chrono::seconds(5), [&] { return ready; }),
			"host handshake completes");
	}
};

enum class Mode { Call, Continuation, Syscall, Replacement, Unlock, Interrupt, InterruptedContinuation };
struct Scenario {
	Mode mode;
	Gate decoyReady, releaseDecoy;
	std::weak_ptr<int> token;
	libsimple_lock_t lock;
	bool completed = false;
};
static Scenario* scenario;

static std::function<void()> replacement() {
	auto token = std::make_shared<int>(1);
	scenario->token = token;
	return [token] {
		check(!scenario->token.expired(), "replacement owns its captures while running");
		scenario->completed = true;
	};
}

static void migratingBody() {
	auto* self = Thread::currentThread().get();
	if (scenario->mode == Mode::Replacement) {
		self->suspend(replacement());
		check(false, "a replaced continuation is never resumed");
	}
	self->suspend(nullptr, scenario->mode == Mode::Unlock ? &scenario->lock : nullptr);
	check(Thread::currentThread().get() == self, "migration preserves the current microthread");
	if (scenario->mode == Mode::Continuation || scenario->mode == Mode::Interrupt ||
		scenario->mode == Mode::InterruptedContinuation)
		check(!scenario->token.expired(), "a suspended continuation survives a decoy microthread");
	scenario->completed = true;
	if (scenario->mode == Mode::Syscall || scenario->mode == Mode::Interrupt)
		Thread::syscallReturn(17);
}

static void run(Mode mode) {
	Scenario state{mode};
	scenario = &state;
	auto thread = std::make_shared<Thread>();
	auto decoy = std::make_shared<Thread>();
	auto call = std::make_shared<Call>();
	call->body = migratingBody;
	if (mode == Mode::Continuation || mode == Mode::Interrupt || mode == Mode::InterruptedContinuation) {
		auto token = std::make_shared<int>(1);
		state.token = token;
		if (mode != Mode::Interrupt) {
			thread->setupKernelThread([token] { migratingBody(); });
			if (mode == Mode::InterruptedContinuation)
				thread->_activeCall = call;
		} else {
			thread->_interruptedContinuation = [token] { migratingBody(); };
			thread->_interrupts.emplace();
			thread->_interrupts.top().interruptedCall = call;
			call->body = [] { Thread::_handleInterruptEnterForCurrentThread(false); };
			thread->_pendingCall = call;
		}
	} else {
		thread->_pendingCall = call;
	}
	decoy->_pendingCall = std::make_shared<Call>();
	decoy->_pendingCall->body = [&] {
		state.decoyReady.release();
		state.releaseDecoy.wait();
	};

	std::thread origin([&] {
		state.lock.owner = pthread_self();
		thread->doWork();
		check(thread->_suspended, "first host returns after suspension");
		decoy->doWork();
	});
	std::thread destination([&] {
		state.decoyReady.wait();
		if (mode == Mode::InterruptedContinuation) {
			thread->_pendingCall = std::make_shared<Call>();
			thread->_pendingCall->kind = Call::Number::InterruptEnter;
			thread->_pendingCall->body = [] { Thread::_handleInterruptEnterForCurrentThread(false); };
		}
		thread->doWork();
		check(state.completed, "resumed work completes on the second host");
		if (mode == Mode::Continuation || mode == Mode::Replacement || mode == Mode::Interrupt ||
			mode == Mode::InterruptedContinuation)
			check(state.token.expired(), "completed continuation releases its captures");
		if (mode == Mode::Syscall || mode == Mode::Interrupt)
			check(call->reply == 17, "syscall return sends the requested result");
		if (mode == Mode::Unlock)
			check(state.lock.unlocks == 1, "suspension releases its lock exactly once");
		state.releaseDecoy.release();
	});
	destination.join();
	origin.join();
	std::printf("PASS migration scenario %d\n", static_cast<int>(mode));
}

static void runLockHandoff() {
	Gate wakeDestination, destinationExiting, originReturned;
	std::atomic<bool> onDestination = false;
	libsimple_lock_t first, second;
	auto thread = std::make_shared<Thread>();
	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->body = [&] {
		thread->suspend(nullptr, &first);
		thread->suspend(nullptr, &second);
	};
	thread->onExit = [&] {
		if (onDestination) {
			destinationExiting.release();
			originReturned.wait();
		}
	};
	first.afterUnlock = [&] {
		wakeDestination.release();
		destinationExiting.wait();
	};
	std::thread origin([&] {
		first.owner = pthread_self();
		thread->doWork();
		originReturned.release();
	});
	std::thread destination([&] {
		wakeDestination.wait();
		second.owner = pthread_self();
		onDestination = true;
		thread->doWork();
	});
	origin.join();
	destination.join();
	check(first.unlocks == 1 && second.unlocks == 1,
		"waking a new host preserves its subsequent suspension lock");
	thread->onExit = nullptr;
	thread->doWork();
	std::puts("PASS suspension lock survives host handoff");
}

// A process killed while a thread of it waits with a continuation leaves that continuation behind, and the
// thread's next call arrives while it is still set. The new call wins: the continuation can never resume (its
// stack went with the process) and is dropped, instead of the exception that ends the server.
static void runStaleContinuation() {
	auto token = std::make_shared<int>(1);
	std::weak_ptr<int> weak = token;
	bool continuationRan = false, callRan = false, threw = false;
	auto thread = std::make_shared<Thread>();
	thread->setupKernelThread([token, &continuationRan] { continuationRan = true; });
	token.reset();
	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->body = [&] { callRan = true; };
	try {
		thread->doWork();
	} catch (const std::exception&) {
		threw = true;
	}
	check(!threw, "a pending call and a stale continuation do not throw");
	check(callRan, "the new call runs");
	check(!continuationRan, "the stale continuation does not");
	check(weak.expired(), "the dropped continuation releases its captures");
	std::puts("PASS stale continuation is dropped");
}

// A nested interrupt_enter is stored while an interrupted call is resumed under the override (`doWork` skips it
// there), and the resume uses up the schedule that was meant for it. Once the override clears, the stored call must
// be scheduled exactly once, or the guest waiting on it hangs. A call stored while the interrupted call runs still
// has its own schedule queued, so it must not get a second one. `waits` is how often the interrupted call suspends;
// `storeAfter` is the suspension after which it stores the call itself, or -1 for the test storing it while it waits.
static void runOverrideStrand(unsigned waits, int storeAfter) {
	unsigned scheduled = 0;
	bool interruptedFinished = false, storedRan = false;
	DarlingServer::Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread>) { ++scheduled; };
	auto thread = std::make_shared<Thread>();
	auto stored = std::make_shared<Call>();
	stored->body = [&] { storedRan = true; };
	auto interrupted = std::make_shared<Call>();
	interrupted->body = [&] {
		for (unsigned i = 0; i < waits; ++i) {
			thread->suspend();
			if (static_cast<int>(i) == storeAfter)
				thread->_pendingCall = stored;
		}
		interruptedFinished = true;
	};
	thread->_pendingCall = interrupted;
	thread->doWork();
	check(thread->_suspended, "the call waits");

	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->kind = Call::Number::InterruptEnter;
	thread->_pendingCall->body = [] { Thread::_handleInterruptEnterForCurrentThread(false); };
	thread->doWork();
	check(waits == 1 ? interruptedFinished : (thread->_pendingCallOverride && thread->_suspended),
		"the interrupted call finishes or waits again under the override");

	if (storeAfter < 0)
		thread->_pendingCall = stored;
	while (!interruptedFinished) {
		check(scheduled == 0, "nothing is scheduled while the interrupted call still waits");
		thread->doWork();
	}
	check(!thread->_pendingCallOverride, "the override is gone");
	check(!storedRan && thread->_pendingCall == stored, "the stored call has not run yet");
	const unsigned expected = (storeAfter == static_cast<int>(waits) - 1) ? 0 : 1;
	check(scheduled == expected, "the stored call is scheduled once, and only if its own schedule was used up");

	thread->doWork();
	check(storedRan && !thread->_pendingCall, "the stored call runs");
	check(scheduled == expected, "running it schedules nothing more");

	// a call that arrives while another runs must not find the flag left over
	auto later = std::make_shared<Call>();
	later->body = [&] { thread->_pendingCall = std::make_shared<Call>(); };
	thread->_pendingCall = later;
	thread->doWork();
	check(scheduled == expected, "the flag does not outlive the override");
	DarlingServer::Server::sharedInstance().scheduler = nullptr;
	std::printf("PASS stored call under the override: waits=%u storeAfter=%d\n", waits, storeAfter);
}

// The reply of a running call reaches the guest before the worker finishes, so the guest's next call stores itself
// and schedules a second worker while the first still has `_running` set. That worker must not lose the call.
static void runCallDuringRun() {
	auto thread = std::make_shared<Thread>();
	int scheduled = 0;
	bool secondRan = false;
	Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread> t) {
		check(t == thread, "the running thread is the one rescheduled");
		++scheduled;
	};
	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->body = [&] {
		{
			std::unique_lock lock(thread->_rwlock);
			thread->_pendingCall = std::make_shared<Call>();
			thread->_pendingCall->body = [&] { secondRan = true; };
		}
		std::thread([&] { thread->doWork(); }).join();
		check(!secondRan, "a second worker does not run a running microthread");
	};
	thread->doWork();
	check(scheduled == 1, "the next call that arrived during the run is rescheduled");
	thread->doWork();
	check(secondRan, "the rescheduled worker runs the next call");
	check(!thread->_rerunRequested, "the re-run request is consumed");
	thread->doWork();
	check(scheduled == 1, "a worker with nothing to do does not reschedule");
	Server::sharedInstance().scheduler = nullptr;
	std::puts("PASS a call arriving during a run is rescheduled");
}

// A resume scheduled while the call is still running bails out the same way; the call then suspends, and the
// worker that finishes must reschedule it, or the resume is lost.
static void runResumeDuringRun() {
	auto thread = std::make_shared<Thread>();
	int scheduled = 0;
	bool resumed = false;
	Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread> t) { ++scheduled; };
	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->body = [&] {
		std::thread([&] { thread->doWork(); }).join();
		thread->suspend();
		resumed = true;
	};
	thread->doWork();
	check(thread->_suspended && !resumed, "the call suspends");
	check(scheduled == 1, "a resume that arrived during the run is rescheduled");
	thread->doWork();
	check(resumed, "the rescheduled worker resumes the call");
	Server::sharedInstance().scheduler = nullptr;
	std::puts("PASS a resume arriving during a run is rescheduled");
}

// A suspended thread resumed with a pending call override keeps its pending call; suspending again must not
// reschedule it (nothing asked for another run), and a pending interrupt must not replace a pending call.
static void runOverrideResuspend() {
	auto thread = std::make_shared<Thread>();
	int scheduled = 0;
	bool otherRan = false;
	Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread> t) { ++scheduled; };
	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->body = [&] {
		thread->suspend();
		thread->suspend();
	};
	thread->doWork();
	thread->_pendingCallOverride = true;
	thread->_pendingCall = std::make_shared<Call>();
	thread->_pendingCall->body = [&] { otherRan = true; };
	thread->doWork();
	check(thread->_suspended, "the call suspends again");
	check(scheduled == 0, "suspending again with a pending call override does not reschedule");
	check(thread->_pendingCall && !otherRan, "the pending call is kept");

	auto interrupt = std::make_shared<Call>();
	auto pending = std::make_shared<Call>();
	// a call that finishes with another still pending leaves the pending call and the queued interrupt alone
	auto busy = std::make_shared<Thread>();
	busy->_pendingInterrupts.push(interrupt);
	busy->_pendingCall = std::make_shared<Call>();
	busy->_pendingCall->body = [&] {
		busy->_pendingCall = pending;
	};
	busy->doWork();
	check(scheduled == 0, "a pending call is not replaced by a pending interrupt");
	check(busy->_pendingCall == pending && busy->_pendingInterrupts.size() == 1, "the interrupt waits behind the pending call");
	Server::sharedInstance().scheduler = nullptr;
	std::puts("PASS a pending call override does not reschedule");
}

// A queued interrupt promoted while the interrupted call is still suspended under the override must not be scheduled
// right away, because that schedule would spuriously resume the interrupted call instead of running the interrupt.
static void runOverrideQueuedInterrupt() {
	unsigned scheduled = 0;
	bool ie2Ran = false;
	Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread>) { ++scheduled; };
	auto thread = std::make_shared<Thread>();
	auto interrupted = std::make_shared<Call>();
	interrupted->body = [&] {
		thread->suspend();
		thread->suspend();
	};
	thread->_pendingCall = interrupted;
	thread->doWork();
	check(thread->_suspended, "the interrupted call waits");

	auto ie2 = std::make_shared<Call>();
	ie2->kind = Call::Number::InterruptEnter;
	ie2->body = [&] { ie2Ran = true; };
	thread->_pendingInterrupts.push(ie2);

	auto ie1 = std::make_shared<Call>();
	ie1->kind = Call::Number::InterruptEnter;
	ie1->body = [] { Thread::_handleInterruptEnterForCurrentThread(false); };
	thread->_pendingCall = ie1;
	thread->doWork();
	check(thread->_suspended && thread->_pendingCallOverride, "the interrupted call waits again under the override");
	check(thread->_pendingCall == ie2 && thread->_pendingInterrupts.empty(), "the queued interrupt is promoted in FIFO order");
	check(scheduled == 0, "promoting under the override does not schedule a spurious resume");
	check(thread->_runPendingCallAfterOverride && !ie2Ran, "the promoted interrupt waits for the override to clear");

	thread->doWork();
	check(!thread->_pendingCallOverride && !ie2Ran, "the interrupted call finishes and clears the override");
	check(thread->_pendingCall == ie2 && !thread->_runPendingCallAfterOverride, "the flag is consumed when the override clears");
	check(scheduled == 1, "the promoted interrupt is scheduled once after the override clears");

	thread->doWork();
	check(ie2Ran && !thread->_pendingCall && scheduled == 1, "the promoted interrupt runs and schedules nothing more");
	Server::sharedInstance().scheduler = nullptr;
	std::puts("PASS queued interrupt promoted under override waits until override clears");
}

// Combined state-machine paths between rerunRequested, _runPendingCallAfterOverride, _pendingCall, _pendingInterrupts,
// and thread termination.
static void runOverrideMergedInteractions() {
	// Case A: rerunRequested and _runPendingCallAfterOverride both true (re-suspend and exit under override)
	{
		unsigned scheduled = 0;
		bool storedRan = false;
		Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread>) { ++scheduled; };
		auto thread = std::make_shared<Thread>();
		auto stored = std::make_shared<Call>();
		stored->kind = Call::Number::InterruptEnter;
		stored->body = [&] { storedRan = true; };
		auto interrupted = std::make_shared<Call>();
		interrupted->body = [&] {
			thread->suspend();
			thread->suspend();
			std::thread([&] { thread->doWork(); }).join();
			thread->suspend();
			std::thread([&] { thread->doWork(); }).join();
		};
		thread->_pendingCall = interrupted;
		thread->doWork();
		auto ie1 = std::make_shared<Call>();
		ie1->kind = Call::Number::InterruptEnter;
		ie1->body = [] { Thread::_handleInterruptEnterForCurrentThread(false); };
		thread->_pendingCall = ie1;
		thread->doWork();
		check(thread->_suspended && thread->_pendingCallOverride, "Case A waits under override");

		thread->_pendingCall = stored;
		thread->doWork();
		check(scheduled == 1, "Case A re-suspend schedules once for rerunRequested");
		check(thread->_runPendingCallAfterOverride && !storedRan, "Case A keeps flag across re-suspend");

		thread->doWork();
		check(!thread->_pendingCallOverride, "Case A override clears");
		check(scheduled == 2, "Case A exit collapses rerunRequested and runStoredCall into one schedule");
		check(!thread->_runPendingCallAfterOverride && !thread->_rerunRequested, "Case A consumes both flags");

		thread->doWork();
		check(storedRan && !thread->_pendingCall && scheduled == 2, "Case A stored call runs");
		Server::sharedInstance().scheduler = nullptr;
	}

	// Case B1: _pendingCall cleared before override clears, empty _pendingInterrupts
	{
		unsigned scheduled = 0;
		Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread>) { ++scheduled; };
		auto thread = std::make_shared<Thread>();
		auto stored = std::make_shared<Call>();
		auto interrupted = std::make_shared<Call>();
		interrupted->body = [&] {
			thread->suspend();
			thread->suspend();
			thread->_pendingCall = nullptr;
		};
		thread->_pendingCall = interrupted;
		thread->doWork();
		auto ie1 = std::make_shared<Call>();
		ie1->kind = Call::Number::InterruptEnter;
		ie1->body = [] { Thread::_handleInterruptEnterForCurrentThread(false); };
		thread->_pendingCall = ie1;
		thread->doWork();
		thread->_pendingCall = stored;
		thread->doWork();
		check(scheduled == 0 && !thread->_runPendingCallAfterOverride, "Case B1 schedules nothing when _pendingCall cleared");
		Server::sharedInstance().scheduler = nullptr;
	}

	// Case B2: _pendingCall cleared before override clears, non-empty _pendingInterrupts
	{
		unsigned scheduled = 0;
		Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread>) { ++scheduled; };
		auto thread = std::make_shared<Thread>();
		auto stored = std::make_shared<Call>();
		auto queued = std::make_shared<Call>();
		queued->kind = Call::Number::InterruptEnter;
		auto interrupted = std::make_shared<Call>();
		interrupted->body = [&] {
			thread->suspend();
			thread->suspend();
			thread->_pendingCall = nullptr;
		};
		thread->_pendingCall = interrupted;
		thread->doWork();
		auto ie1 = std::make_shared<Call>();
		ie1->kind = Call::Number::InterruptEnter;
		ie1->body = [] { Thread::_handleInterruptEnterForCurrentThread(false); };
		thread->_pendingCall = ie1;
		thread->doWork();
		thread->_pendingCall = stored;
		thread->_pendingInterrupts.push(queued);
		thread->doWork();
		check(thread->_pendingCall == queued && thread->_pendingInterrupts.empty(), "Case B2 promotes queued interrupt");
		check(scheduled == 1 && !thread->_runPendingCallAfterOverride, "Case B2 schedules queued interrupt and clears flag");
		Server::sharedInstance().scheduler = nullptr;
	}

	// Case C: _terminating and _dead while _runPendingCallAfterOverride is set
	{
		unsigned scheduled = 0;
		Server::sharedInstance().scheduler = [&](std::shared_ptr<Thread>) { ++scheduled; };
		auto thread = std::make_shared<Thread>();
		auto stored = std::make_shared<Call>();
		auto interrupted = std::make_shared<Call>();
		interrupted->body = [&] {
			thread->suspend();
			thread->suspend();
			thread->_terminating = true;
			thread->_dead = true;
		};
		thread->_pendingCall = interrupted;
		thread->doWork();
		auto ie1 = std::make_shared<Call>();
		ie1->kind = Call::Number::InterruptEnter;
		ie1->body = [] { Thread::_handleInterruptEnterForCurrentThread(false); };
		thread->_pendingCall = ie1;
		thread->doWork();
		thread->_pendingCall = stored;
		thread->doWork();
		check(scheduled == 0, "Case C does not schedule a terminating dead thread");
		Server::sharedInstance().scheduler = nullptr;
	}

	std::puts("PASS merged override interactions");
}

int main() {
	for (auto mode : {Mode::Call, Mode::Continuation, Mode::Syscall, Mode::Replacement,
		Mode::Unlock, Mode::Interrupt, Mode::InterruptedContinuation})
		run(mode);
	runLockHandoff();
	runStaleContinuation();
	runOverrideStrand(2, -1);
	runOverrideStrand(3, -1);
	runOverrideStrand(1, 0);
	runOverrideStrand(2, 0);
	runOverrideStrand(2, 1);
	runCallDuringRun();
	runResumeDuringRun();
	runOverrideResuspend();
	runOverrideQueuedInterrupt();
	runOverrideMergedInteractions();
	return 0;
}
