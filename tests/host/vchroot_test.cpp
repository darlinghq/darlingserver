// SPDX-License-Identifier: GPL-3.0-or-later
// Real vchroot methods, generated call destructor and FD implementation, with
// native directory descriptors and a minimal Process/Thread/reply adapter.
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <shared_mutex>
#include <string>
#include <system_error>
#include <utility>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#pragma GCC diagnostic ignored "-Wunused-function"
#include <darlingserver/rpc.h>
#pragma GCC diagnostic pop
#include <darlingserver/utility.hpp>

static bool failAllocation;
static unsigned liveArrays;
__attribute__((noinline)) void* operator new(std::size_t size) {
	if (std::exchange(failAllocation, false)) throw std::bad_alloc();
	if (void* value = std::malloc(size ? size : 1)) return value;
	throw std::bad_alloc();
}
__attribute__((noinline)) void* operator new[](std::size_t size) {
	void* value = ::operator new(size);
	++liveArrays;
	return value;
}
__attribute__((noinline)) void operator delete(void* value) noexcept { std::free(value); }
__attribute__((noinline)) void operator delete(void* value, std::size_t) noexcept { std::free(value); }
__attribute__((noinline)) void operator delete[](void* value) noexcept {
	if (value) { --liveArrays; std::free(value); }
}
__attribute__((noinline)) void operator delete[](void* value, std::size_t) noexcept { ::operator delete[](value); }

static unsigned checks, failures;
static void check(bool passed, const char* message) {
	++checks;
	std::printf("%s: %s\n", passed ? "PASS" : "FAIL", message);
	failures += !passed;
}
static void require(bool condition, const char* message) {
	if (!condition) {
		std::fprintf(stderr, "BLOCKED: %s (errno %d)\n", message, errno);
		std::exit(2);
	}
}
static int trackedDescriptor = -1;
static unsigned closes;
static int observed_close(int fd) {
	if (fd == trackedDescriptor) ++closes;
	return ::close(fd);
}
#define close observed_close
#include VCHROOT_UTILITY_SOURCE
#undef close

static bool failReadlink;
static ssize_t observed_readlink(const char* path, char* buffer, size_t size) {
	return ::readlink(failReadlink ? "/proc/self/fd/-1" : path, buffer, size);
}
namespace DarlingServer {
struct Process {
	mutable std::shared_mutex _rwlock;
	std::shared_ptr<FD> _vchrootDescriptor, replacement;
	std::string _cachedVchrootPath;
	std::string capturedVchrootPath() const;
	void setVchrootDirectory(std::shared_ptr<FD>);
	std::string vchrootPath() {
		auto result = capturedVchrootPath();
		// Publish after the real getter releases its lock, before the caller
		// uses its result. This schedules the two-getter race without threads.
		if (replacement) setVchrootDirectory(std::move(replacement));
		return result;
	}
	bool writeMemory(uint64_t address, const void* data, size_t length, int*) {
		std::memcpy(reinterpret_cast<void*>(address), data, length);
		return true;
	}
};
struct Thread {
	std::shared_ptr<Process> owner;
	std::shared_ptr<Process> process() { return owner; }
};
struct Call {
	struct Vchroot {
		std::weak_ptr<Thread> _thread;
		decltype(dserver_rpc_call_vchroot_t{}.body) _body{};
		int code = 1;
		void _sendReply(int result) { code = result; }
		void processCall();
#define close observed_close
#include VCHROOT_DESTRUCTOR_INC
#undef close
	};
	struct VchrootPath {
		std::weak_ptr<Thread> _thread;
		decltype(dserver_rpc_call_vchroot_path_t{}.body) _body{};
		int code = 1;
		uint64_t length = 1;
		void _sendReply(int result, uint64_t size) { code = result; length = size; }
		void processCall();
	};
};
}
#define vchrootPath capturedVchrootPath
#define readlink observed_readlink
#include VCHROOT_PROCESS_INC
#undef readlink
#undef vchrootPath
// The unchanged baseline catches system_error by value.
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcatch-value"
#endif
#include VCHROOT_CALL_INC
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

using namespace DarlingServer;
static std::string oldPath, nextPath;
static int openDirectory(const std::string& path) {
	int fd = open(path.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
	require(fd >= 0, "open private directory");
	return fd;
}
static bool closed(int fd) { return fcntl(fd, F_GETFD) < 0 && errno == EBADF; }
struct Context {
	std::shared_ptr<Process> process = std::make_shared<Process>();
	std::shared_ptr<Thread> thread = std::make_shared<Thread>();
	int original = openDirectory(oldPath);
	Context() {
		thread->owner = process;
		process->setVchrootDirectory(std::make_shared<FD>(original));
	}
	std::unique_ptr<Call::Vchroot> call(int fd) {
		auto result = std::make_unique<Call::Vchroot>();
		result->_thread = thread;
		result->_body.directory_fd = fd;
		return result;
	}
	void destroy() { thread->owner.reset(); process.reset(); }
};
enum class Failure { None, Allocation, Readlink };
static void replacement(Failure failure, const char* description) {
	Context context;
	int fd = openDirectory(nextPath);
	trackedDescriptor = fd;
	closes = 0;
	auto call = context.call(fd);
	unsigned arrays = liveArrays;
	failAllocation = failure == Failure::Allocation;
	failReadlink = failure == Failure::Readlink;
	call->processCall();
	failAllocation = failReadlink = false;
	bool success = failure == Failure::None;
	int expectedError = success ? 0 : failure == Failure::Readlink ? -ENOENT : std::numeric_limits<int>::min();
	int current = success ? fd : context.original;
	bool passed = call->code == expectedError && liveArrays == arrays &&
		call->_body.directory_fd == (failure == Failure::Allocation ? fd : -1) &&
		context.process->_vchrootDescriptor->fd() == current && !closed(current) &&
		context.process->_cachedVchrootPath == (success ? nextPath : oldPath);
	// The call owns a rejected descriptor only when allocation failed before handoff.
	call.reset();
	passed &= success ? !closed(fd) && closes == 0 : closed(fd) && closes == 1;
	context.destroy();
	passed &= closed(fd) && closes == 1;
	trackedDescriptor = -1;
	check(passed, description);
}

static void pathSnapshot() {
	Context context;
	char buffer[4096]{};
	Call::VchrootPath call;
	call._thread = context.thread;
	call._body.buffer = reinterpret_cast<uintptr_t>(buffer);
	call._body.buffer_size = sizeof(buffer);
	context.process->replacement = std::make_shared<FD>(openDirectory(nextPath));
	call.processCall();
	check(call.code == 0 && std::strcmp(buffer, oldPath.c_str()) == 0 && call.length == oldPath.size() &&
		context.process->_cachedVchrootPath == nextPath, "path bytes and length use one snapshot");
}

int main(int argc, char** argv) {
	if (argc != 2) return 2;
	alarm(20);
	oldPath = std::string(argv[1]) + "/previous-root-with-allocated-path-storage";
	nextPath = std::string(argv[1]) + "/replacement-root";
	require(mkdir(oldPath.c_str(), 0700) == 0 && mkdir(nextPath.c_str(), 0700) == 0, "create private directories");
	replacement(Failure::None, "successful replacement and descriptor ownership");
	replacement(Failure::Allocation, "allocation failure before ownership transfer");
	replacement(Failure::Readlink, "readlink failure preserves state and releases resources");
	pathSnapshot();
	std::printf("%u vchroot cases, %u failures\n", checks, failures);
	return failures ? 1 : 0;
}
