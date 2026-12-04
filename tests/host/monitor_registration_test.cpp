// Regression for the real monitor registration methods, native epoll and locks.
// Each case exits in a child so a retained mutex cannot hang later cases or be destroyed.
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <vector>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/wait.h>
#include <unistd.h>

// GCC also reports the existing constructor-order warning at these member
// declarations. Keep that warning outside the strict checks of the registry methods.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wreorder"
#include <darlingserver/monitor.hpp>
#pragma GCC diagnostic pop

static bool failAllocation = false;
__attribute__((noinline)) void* operator new(std::size_t size) {
	if (failAllocation) {
		failAllocation = false;
		throw std::bad_alloc();
	}
	if (void* value = std::malloc(size ? size : 1)) return value;
	throw std::bad_alloc();
}
__attribute__((noinline)) void operator delete(void* value) noexcept { std::free(value); }
__attribute__((noinline)) void operator delete(void* value, std::size_t) noexcept { std::free(value); }

static bool check(bool condition, const char* description) {
	if (!condition) std::fprintf(stderr, "FAIL: %s\n", description);
	return condition;
}

static void require(bool condition, const char* description) {
	if (condition) return;
	std::fprintf(stderr, "BLOCKED: %s: %s\n", description, std::generic_category().message(errno).c_str());
	_exit(2);
}

namespace DarlingServer {
// The outer Server is a stand-in with the production container and lock types.
// The Monitor declaration and methods, and the FD implementation, are real.
class Server {
public:
	int _epollFD = epoll_create1(EPOLL_CLOEXEC);
	int _wakeupFD = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	std::vector<std::shared_ptr<Monitor>> _monitors, _monitorsWaitingToDie;
	std::mutex _monitorsLock;

	Server() { require(_epollFD >= 0 && _wakeupFD >= 0, "native epoll/eventfd prerequisite"); }
	void addMonitor(std::shared_ptr<Monitor>);
	void removeMonitor(std::shared_ptr<Monitor>);
	bool owns(const std::shared_ptr<Monitor>& monitor) const { return monitor->_server == this; }
	bool unattached(const std::shared_ptr<Monitor>& monitor) const { return !monitor->_server; }

	bool locksAvailable(const std::shared_ptr<Monitor>& monitor) {
		bool registryAvailable = false, monitorAvailable = false;
		// Probe from another thread: relocking an owned nonrecursive mutex is invalid.
		std::thread probe([&] {
			std::unique_lock registry(_monitorsLock, std::try_to_lock);
			registryAvailable = registry.owns_lock();
			std::unique_lock local(monitor->_lock, std::try_to_lock);
			monitorAvailable = local.owns_lock();
		});
		probe.join();
		return registryAvailable && monitorAvailable;
	}
};
}

#include MONITOR_REGISTRATION_INC

using namespace DarlingServer;

struct Pipe {
	std::shared_ptr<FD> reader;
	int writer;
	Pipe() {
		int fds[2];
		require(pipe2(fds, O_CLOEXEC | O_NONBLOCK) == 0, "native pipe prerequisite");
		reader = std::make_shared<FD>(fds[0]);
		writer = fds[1];
	}
	~Pipe() { close(writer); }
};

static std::shared_ptr<Monitor> makeMonitor(const std::shared_ptr<FD>& fd) {
	return std::make_shared<Monitor>(fd, Monitor::Event::Readable, false, false, nullptr);
}

static bool inKernel(Server& server, const std::shared_ptr<Monitor>& monitor) {
	struct epoll_event event{};
	event.events = EPOLLIN;
	event.data.ptr = monitor.get();
	if (epoll_ctl(server._epollFD, EPOLL_CTL_MOD, monitor->fd()->fd(), &event) == 0) return true;
	require(errno == ENOENT, "native registration query");
	return false;
}

static bool normalAndDuplicate(Server& server) {
	Pipe pipe;
	auto monitor = makeMonitor(pipe.reader);
	server.addMonitor(monitor);
	server.addMonitor(monitor);
	if (!check(server._monitors.size() == 1 && server._monitors.front() == monitor &&
		server.owns(monitor) && inKernel(server, monitor), "duplicate add preserves the active registration")) return false;
	auto unused = makeMonitor(pipe.reader);
	server.removeMonitor(unused);
	if (!check(server._monitors.size() == 1 && server._monitors.front() == monitor &&
		server._monitorsWaitingToDie.empty() && server.unattached(unused), "unregistered removal is a no-op")) return false;
	server.removeMonitor(monitor);
	server.removeMonitor(monitor);
	eventfd_t wakeups = 0;
	return check(server._monitors.empty() && server._monitorsWaitingToDie.size() == 1 &&
		server._monitorsWaitingToDie.front() == monitor && server.unattached(monitor) && !inKernel(server, monitor),
		"removal retains the same monitor once in deferred ownership and removes its native registration") &&
		check(eventfd_read(server._wakeupFD, &wakeups) == 0 && wakeups == 1, "only successful removal wakes the event loop") &&
		check(server.locksAvailable(monitor), "success and no-op paths release both locks");
}

static bool addAllocationFailure(Server& server) {
	Pipe pipe;
	auto monitor = makeMonitor(pipe.reader);
	bool rejected = false;
	failAllocation = true;
	try { server.addMonitor(monitor); }
	catch (const std::bad_alloc&) { rejected = true; }
	failAllocation = false;
	bool passed = check(rejected && server._monitors.empty() && server.unattached(monitor) && !inKernel(server, monitor),
		"failed add allocation leaves the monitor unattached and unregistered");
	passed &= check(server.locksAvailable(monitor), "failed add allocation releases both locks");
	if (!passed) return false;
	server.addMonitor(monitor);
	return check(server._monitors.size() == 1 && server._monitors.front() == monitor &&
		server.owns(monitor) && inKernel(server, monitor), "add succeeds when retried after allocation failure");
}

static bool removeAllocationFailure(Server& server) {
	Pipe pipe;
	auto monitor = makeMonitor(pipe.reader);
	server.addMonitor(monitor);
	bool rejected = false;
	failAllocation = true;
	try { server.removeMonitor(monitor); }
	catch (const std::bad_alloc&) { rejected = true; }
	failAllocation = false;
	bool passed = check(rejected && server._monitors.size() == 1 && server._monitors.front() == monitor &&
		server._monitorsWaitingToDie.empty() && server.owns(monitor) && inKernel(server, monitor),
		"failed remove allocation preserves the complete active registration");
	passed &= check(server.locksAvailable(monitor), "failed remove allocation releases both locks");
	if (!passed) return false;
	server.removeMonitor(monitor);
	return check(server._monitors.empty() && server.unattached(monitor) && !inKernel(server, monitor) &&
		server._monitorsWaitingToDie.size() == 1 && server._monitorsWaitingToDie.front() == monitor,
		"remove retry transfers the same monitor to deferred ownership");
}

static bool addKernelFailure(Server& server) {
	Pipe pipe;
	auto first = makeMonitor(pipe.reader);
	auto duplicate = makeMonitor(pipe.reader);
	server.addMonitor(first);
	int failure = 0;
	try { server.addMonitor(duplicate); }
	catch (const std::system_error& error) { failure = error.code().value(); }
	bool passed = check(failure == EEXIST && server._monitors.size() == 1 && server._monitors.front() == first &&
		server.owns(first) && server.unattached(duplicate) && inKernel(server, first),
		"native ADD failure preserves the original registration and leaves the new monitor unattached");
	passed &= check(server.locksAvailable(duplicate), "native ADD failure releases both locks");
	if (!passed) return false;
	server.removeMonitor(first);
	server.addMonitor(duplicate);
	return check(server._monitors.size() == 1 && server._monitors.front() == duplicate &&
		server.owns(duplicate) && inKernel(server, duplicate), "add retry succeeds after the duplicate registration is removed");
}

static bool removeKernelFailure(Server& server) {
	Pipe pipe;
	auto monitor = makeMonitor(pipe.reader);
	server.addMonitor(monitor);
	const int retained = dup(server._epollFD);
	require(retained >= 0, "retain actual epoll object");
	require(close(server._epollFD) == 0, "close registration descriptor");
	server._epollFD = -1;
	int failure = 0;
	try { server.removeMonitor(monitor); }
	catch (const std::system_error& error) { failure = error.code().value(); }
	server._epollFD = retained;
	bool passed = check(failure == EBADF && server._monitors.size() == 1 && server._monitors.front() == monitor &&
		server._monitorsWaitingToDie.empty() && server.owns(monitor) && inKernel(server, monitor),
		"native DEL failure preserves the complete active registration");
	passed &= check(server.locksAvailable(monitor), "native DEL failure releases both locks");
	if (!passed) return false;
	server.removeMonitor(monitor);
	return check(server._monitors.empty() && server.unattached(monitor) && !inKernel(server, monitor),
		"remove retry succeeds after the epoll descriptor is restored");
}

static bool isolated(bool (*control)(Server&), const char* name) {
	std::fflush(nullptr);
	const pid_t child = fork();
	require(child >= 0, "isolated-control fork");
	if (child == 0) {
		alarm(3);
		Server server;
		bool passed = false;
		try { passed = control(server); }
		catch (const std::exception& error) {
			failAllocation = false;
			std::fprintf(stderr, "FAIL: %s: unexpected exception: %s\n", name, error.what());
		}
		// Exit before destroying the Server: the historical defect can leave its mutex locked.
		std::fflush(nullptr);
		_exit(passed ? 0 : 1);
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	require(waited == child, "isolated-control wait");
	const bool passed = WIFEXITED(status) && WEXITSTATUS(status) == 0;
	const bool blocked = WIFEXITED(status) && WEXITSTATUS(status) == 2;
	if (WIFSIGNALED(status)) std::fprintf(stderr, "%s: child ended with signal %d\n", name, WTERMSIG(status));
	std::printf("%s: %s\n", passed ? "PASS" : blocked ? "BLOCKED" : "FAIL", name);
	return passed;
}

int main() {
	alarm(20);
	unsigned failures = 0;
	failures += !isolated(normalAndDuplicate, "successful and duplicate registration");
	failures += !isolated(addAllocationFailure, "add allocation failure and retry");
	failures += !isolated(removeAllocationFailure, "remove allocation failure and retry");
	failures += !isolated(addKernelFailure, "native ADD failure and retry");
	failures += !isolated(removeKernelFailure, "native DEL failure and retry");
	std::printf("monitor registration: 5 cases, %u failures\n", failures);
	return failures ? 1 : 0;
}
