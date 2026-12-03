// Compile the exact kernelSync body with native synchronization, then with
// controlled synchronization that models an allowed spurious wake/predicate retry.
// Stop the old ordering before it can notify a destroyed condition variable.
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>
#include <unistd.h>

namespace NativeCompletion {
namespace DarlingServer {
struct Thread {
	static void kernelAsync(std::function<void()> function) {
		// Model work that finishes before submission returns. Joining here keeps
		// this native positive case safe even with the unmodified implementation.
		std::thread worker(std::move(function));
		worker.join();
	}
	static void kernelSync(std::function<void()>);
};
}
#include KERNEL_SYNC_INC

static bool run() {
	unsigned calls = 0;
	int result = 0;
	bool onWorker = false;
	const auto caller = std::this_thread::get_id();
	DarlingServer::Thread::kernelSync([&] {
		++calls;
		result = 42;
		onWorker = std::this_thread::get_id() != caller;
	});
	return calls == 1 && result == 42 && onWorker;
}
}

namespace ControlledCompletion {
static std::atomic<unsigned> notifications{0};
static std::atomic<bool> destroyed{false};
static thread_local bool notifier = false;
static std::thread worker;

namespace Types {
using ::std::function;
using ::std::unique_lock;
class mutex {
	std::mutex native;
public:
	void lock() { native.lock(); }
	void unlock() {
		native.unlock();
		// The caller may now destroy this mutex. Only external state is used below.
		if (notifier && notifications == 0) {
			const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
			while (!destroyed && std::chrono::steady_clock::now() < until) std::this_thread::yield();
			if (destroyed) {
				std::fputs("FAIL caller destroyed completion state before notification\n", stderr);
				std::fflush(stderr);
				std::_Exit(86); // Do not invoke a member on the destroyed condition variable.
			}
			std::fputs("FAIL timed out forcing the completion ordering\n", stderr);
			std::fflush(stderr);
			std::_Exit(87); // A scheduling timeout must never turn into a passing case.
		}
	}
};
class condition_variable {
public:
	~condition_variable() { destroyed = true; }
	void notify_all() noexcept { ++notifications; }
	template<class Lock, class Predicate> void wait(Lock& lock, Predicate predicate) {
		while (!predicate()) {
			lock.unlock();
			std::this_thread::yield();
			lock.lock();
		}
	}
};
}
namespace DarlingServer {
struct Thread {
	static void kernelAsync(std::function<void()> function) {
		worker = std::thread([function = std::move(function)] {
			notifier = true;
			function();
		});
	}
	static void kernelSync(std::function<void()>);
};
}
// Select the controlled types for the unchanged body without redefining std as a macro.
namespace std = Types;
#include KERNEL_SYNC_INC

static bool run() {
	unsigned calls = 0;
	int result = 0;
	DarlingServer::Thread::kernelSync([&] { ++calls; result = 42; });
	worker.join();
	return calls == 1 && result == 42 && notifications == 1 && destroyed;
}
}

int main() {
	alarm(5);
	const bool native = NativeCompletion::run();
	std::printf("%s native completion before the caller waits runs once and publishes its result\n", native ? "PASS" : "FAIL");
	std::fflush(stdout);
	const bool controlled = ControlledCompletion::run();
	std::printf("%s notification completes before the caller destroys its completion state\n", controlled ? "PASS" : "FAIL");
	return native && controlled ? 0 : 1;
}
