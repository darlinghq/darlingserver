// A fork child's task keeps its parent's architecture, whatever architecture the child reports.
// The Process constructor is the real one, cut out of src/process.cpp by tests/host/process-ctor-inc.sh
// into the file named by PROCESS_CTOR_INC; Process's other members, the registry and duct-tape are stand-ins.
// The parent is found the way the server finds it: through the PPid line of /proc/<pid>/status.
// Lifetime descriptor controls use native pipes/pidfds and the production FD owner.
#include <array>
#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstdint>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <new>
#include <cstdio>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <ostream>
#include <shared_mutex>
#include <string>
#include <system_error>
#include <vector>
#include <sys/syscall.h>
#include <unistd.h>
#include <darlingserver/utility.hpp>
#include "../../src/linux-syscalls.h"

static bool failNextAllocation = false;
static bool allocationFailureObserved = false;
void* operator new(std::size_t length) {
	if (failNextAllocation) {
		failNextAllocation = false;
		allocationFailureObserved = true;
		throw std::bad_alloc();
	}
	if (void* memory = std::malloc(length ? length : 1)) return memory;
	throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }

typedef int dserver_rpc_architecture_t;
typedef struct { uint32_t darling_flags; } dserver_cs_state_t;
struct dtape_task_t { dserver_rpc_architecture_t architecture; };
struct dtape_semaphore_t {};

static std::vector<std::unique_ptr<dtape_task_t>> tasks;
static std::function<void()> beforeTaskCreate;
static dtape_task_t* dtape_task_create(dtape_task_t*, int, void*, dserver_rpc_architecture_t architecture) {
	if (beforeTaskCreate) {
		auto callback = std::move(beforeTaskCreate);
		beforeTaskCreate = nullptr;
		callback();
	}
	tasks.push_back(std::make_unique<dtape_task_t>(dtape_task_t{architecture}));
	return tasks.back().get();
}
static dtape_semaphore_t* dtape_semaphore_create(dtape_task_t*, int) { return nullptr; }
static void dtape_task_inherit_dyld_info(dtape_task_t*, dtape_task_t*) {}
static void dtape_task_set_executable_uuid(dtape_task_t*, const uint8_t*) {}

struct NullBuf : std::streambuf { int overflow(int c) override { return c; } };
static NullBuf nullBuf;
static std::ostream nullStream(&nullBuf);
static struct { std::ostream& info() const { return nullStream; } } processLog;

namespace DarlingServer {
	namespace CodeSigning {
		struct Image {};
		static uint32_t darlingFlagsInheritedByFork(uint32_t flags) { return flags; }
	}

	struct Process {
		enum class Architecture { Invalid = 0, i386, x86_64, ARM32, ARM64 };
		using ID = pid_t;
		using NSID = ID;

		ID _pid;
		NSID _nspid;
		bool _spawnPortsEligible = false;
		Architecture _architecture;
		std::shared_ptr<FD> _pidfd;
		FD _procDirectory;
		mutable std::shared_mutex _rwlock;
		std::string _cachedVchrootPath;
		std::shared_ptr<FD> _vchrootDescriptor;
		dtape_task_t* _dtapeTask = nullptr;
		std::weak_ptr<Process> _parentProcess;
		std::weak_ptr<Process> _responsibleProcess;
		bool _forkParentGone = false;
		dtape_semaphore_t* _dtapeForkWaitSemaphore = nullptr;
		std::vector<uint32_t> _groups;
		bool _materializeDatalessFiles = true;
		bool _background = false;
		dserver_cs_state_t _csState {};
		std::shared_ptr<const CodeSigning::Image> _csImage;
		bool _csMayRegister = false;
		std::array<uint8_t, 16> _executableUuid = {};
		void _resetCodeSigningState() {}

#if PROCESS_OWNS_LIFETIME_FD
		using Lifetime = FD;
#else
		using Lifetime = int;
#endif
		Process(ID id, NSID nsid, Architecture architecture, Lifetime pipe = -1, bool forkChild = false, NSID forkParentNSID = 0);
	};

	static struct {
		std::map<pid_t, std::shared_ptr<Process>> m;
		std::optional<std::shared_ptr<Process>> lookupEntryByID(pid_t id) {
			if (m.count(id)) return m[id];
			return std::nullopt;
		}
		std::optional<std::shared_ptr<Process>> lookupEntryByNSID(pid_t nsid) {
			for (auto& [id, p] : m) if (p->_nspid == nsid) return p;
			return std::nullopt;
		}
	} registry;
	static decltype(registry)& processRegistry() { return registry; }
}

#include PROCESS_CTOR_INC

using namespace DarlingServer;
using Arch = Process::Architecture;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static bool hasArchitecture(const Process& p, Arch a) {
	return p._architecture == a && p._dtapeTask && p._dtapeTask->architecture == static_cast<dserver_rpc_architecture_t>(a);
}

static Process::Lifetime transfer(FD& descriptor) {
#if PROCESS_OWNS_LIFETIME_FD
	return std::move(descriptor);
#else
	return descriptor.extract();
#endif
}

static std::vector<int> descriptors() {
	auto closeDirectory = [](DIR* value) { closedir(value); };
	std::unique_ptr<DIR, decltype(closeDirectory)> directory(opendir("/proc/self/fd"), closeDirectory);
	if (!directory) throw std::runtime_error("enumerate native descriptors");
	std::vector<int> result;
	for (;;) {
		errno = 0;
		dirent* entry = readdir(directory.get());
		if (!entry) {
			if (errno) throw std::system_error(errno, std::generic_category(), "read native descriptors");
			break;
		}
		char* end = nullptr;
		long value = std::strtol(entry->d_name, &end, 10);
		if (end && !*end && value >= 0 && value != dirfd(directory.get())) result.push_back(value);
	}
	if (closedir(directory.release()) != 0) throw std::runtime_error("close descriptor enumeration");
	std::sort(result.begin(), result.end());
	return result;
}

static void descriptorOwnership() {
	const auto before = descriptors();
	bool failed = false;
	allocationFailureObserved = false;
	failNextAllocation = true;
	try { Process child(getpid(), 2, Arch::x86_64); }
	catch (const std::bad_alloc&) { failed = true; }
	failNextAllocation = false;
	const auto after = descriptors();
	CHECK(failed && allocationFailureObserved && before == after, "pidfd shared-owner allocation failure closes the just-opened native descriptor");
	// The historical constructor leaks this descriptor. Keep its regression
	// failure isolated instead of carrying that resource into later controls.
	for (int fd : after) if (std::find(before.begin(), before.end(), fd) == before.end()) close(fd);

	int nativePipe[2];
	if (pipe(nativePipe) != 0) throw std::runtime_error("native lifetime pipe");
	FD reader(nativePipe[0]), writer(nativePipe[1]);
	FD supplied(dup(reader.fd()));
	int submitted = supplied.fd();
	if (submitted < 0) throw std::runtime_error("duplicate lifetime input");
	failed = false;
	allocationFailureObserved = false;
	failNextAllocation = true;
	try { Process child(getpid(), 2, Arch::x86_64, transfer(supplied)); }
	catch (const std::bad_alloc&) { failed = true; }
	failNextAllocation = false;
	bool closed = fcntl(submitted, F_GETFD) < 0 && errno == EBADF;
	CHECK(failed && allocationFailureObserved && supplied.fd() == -1 && closed, "supplied lifetime descriptor stays owned across shared-owner allocation failure");
	CHECK(fcntl(reader.fd(), F_GETFD) >= 0, "failed lifetime adoption preserves the independent caller descriptor");
	if (!closed) close(submitted);

	supplied = FD(dup(reader.fd()));
	submitted = supplied.fd();
	if (submitted < 0) throw std::runtime_error("duplicate successful lifetime input");
	{
		Process child(getpid(), 2, Arch::x86_64, transfer(supplied));
		CHECK(supplied.fd() == -1 && child._pidfd->fd() == submitted && fcntl(submitted, F_GETFD) >= 0,
			"successful construction transfers the same native lifetime descriptor without duplicating it");
	}
	CHECK(fcntl(submitted, F_GETFD) < 0 && errno == EBADF, "destroying the constructed owner closes its lifetime descriptor");

	supplied = FD(dup(reader.fd()));
	submitted = supplied.fd();
	if (submitted < 0) throw std::runtime_error("duplicate failing lifetime input");
	bool reachedTaskCreate = false;
	beforeTaskCreate = [&] {
		reachedTaskCreate = true;
		throw std::runtime_error("constructor failure after lifetime adoption");
	};
	failed = false;
	try { Process child(getpid(), 2, Arch::x86_64, transfer(supplied)); }
	catch (const std::runtime_error&) { failed = true; }
	beforeTaskCreate = nullptr;
	CHECK(failed && reachedTaskCreate && fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"a later constructor exception releases the adopted lifetime descriptor");
}

int main(int, char**) {
	descriptorOwnership();
	// this process stands in for the child, its parent for the parent the server already knows
	{
		Process orphan(getpid(), 2, Arch::x86_64, -1, true);
		CHECK(hasArchitecture(orphan, Arch::x86_64), "a fork child without a known parent keeps the reported architecture");
		CHECK(orphan._materializeDatalessFiles, "a process without a known parent allows dataless materialization");
	}

	registry.m[getppid()] = std::make_shared<Process>(getppid(), 1, Arch::ARM64, -1, false);
	registry.m[getppid()]->_materializeDatalessFiles = false;

	Process child(getpid(), 2, Arch::x86_64, -1, true);
	CHECK(child._parentProcess.lock() == registry.m[getppid()], "the parent is found through PPid");
	CHECK(hasArchitecture(child, Arch::ARM64), "a fork child's task takes its parent's architecture, not the reported one");
	CHECK(!child._materializeDatalessFiles, "a fork child inherits the parent's dataless materialization policy");

	Process execd(getpid(), 2, Arch::x86_64, -1, false);
	CHECK(hasArchitecture(execd, Arch::x86_64), "a process that is no fork child keeps the reported architecture");

	// the process that called fork() died before the child checked in, so PPid names the reaper, not the forker
	{
		auto reaper = registry.m[getppid()];
		Process orphaned(getpid(), 2, Arch::x86_64, -1, true, 77);
		CHECK(orphaned._forkParentGone, "a fork child whose named parent is gone is marked, so that no one is woken for it");
		CHECK(orphaned._parentProcess.lock() == reaper, "it still inherits from the process the kernel reports");

		auto forker = std::make_shared<Process>(getpid(), 77, Arch::i386, -1, false);
		registry.m[4242] = forker;
		Process named(getpid(), 2, Arch::x86_64, -1, true, 77);
		CHECK(!named._forkParentGone && named._parentProcess.lock() == forker, "a fork child takes the parent it names over the one PPid reports");
		CHECK(hasArchitecture(named, Arch::i386), "and inherits that parent's architecture");

		Process unnamed(getpid(), 2, Arch::x86_64, -1, true);
		CHECK(!unnamed._forkParentGone && unnamed._parentProcess.lock() == reaper, "a fork child that names no parent keeps the PPid lookup");
	}

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
