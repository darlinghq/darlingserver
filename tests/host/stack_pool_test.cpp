// Link the actual StackPool implementation and refuse C++ allocation during
// stack return and reuse. Child exit releases mappings retained by the pool.
#include <darlingserver/stack-pool.hpp>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <new>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static bool refuseAllocation = false;
void* operator new(std::size_t size) {
	if (refuseAllocation) throw std::bad_alloc();
	if (void* value = std::malloc(size ? size : 1)) return value;
	throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }

static bool boundedReturn(unsigned capacity, bool guards) {
	const long nativePageSize = sysconf(_SC_PAGESIZE);
	if (nativePageSize <= 0) return false;
	const size_t pageSize = static_cast<size_t>(nativePageSize);
	DarlingServer::StackPool pool(capacity, pageSize * 2, guards);
	std::array<DarlingServer::StackPool::Stack, 9> stacks;
	std::array<void*, 9> bases;
	for (unsigned index = 0; index <= capacity; ++index) {
		pool.allocate(stacks[index]);
		if (!stacks[index]) return false;
		bases[index] = stacks[index].base;
	}
	refuseAllocation = true;
	for (unsigned index = 0; index <= capacity; ++index) {
		pool.free(stacks[index]);
		if (stacks[index]) return false;
	}
	unsigned char resident = 0;
	errno = 0;
	if (mincore(bases[capacity], pageSize, &resident) != -1 || errno != ENOMEM) return false;
	for (unsigned index = 0; index < capacity; ++index) {
		if (mincore(bases[index], pageSize, &resident) != 0) return false;
	}
	// A nonempty cache reuses one of its retained mappings without allocating.
	// A zero-sized cache obtains and releases a fresh mapping instead.
	pool.allocate(stacks[0]);
	if (!stacks[0]) return false;
	bool reused = capacity == 0;
	for (unsigned index = 0; index < capacity; ++index) {
		if (stacks[0].base == bases[index]) reused = true;
	}
	if (!reused) return false;
	pool.free(stacks[0]);
	refuseAllocation = false;
	return !stacks[0];
}

static bool isolated(unsigned capacity, bool guards) {
	std::fflush(nullptr);
	const pid_t child = fork();
	if (child < 0) {
		std::perror("fork");
		return false;
	}
	if (!child) {
		alarm(3);
		std::set_terminate([] { std::_Exit(73); });
		bool passed = false;
		try { passed = boundedReturn(capacity, guards); }
		catch (const std::exception& error) {
			refuseAllocation = false;
			std::fprintf(stderr, "StackPool case threw: %s\n", error.what());
		}
		std::_Exit(passed ? 0 : 1);
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	if (waited != child) {
		std::perror("waitpid");
		return false;
	}
	if (WIFSIGNALED(status)) {
		std::fprintf(stderr, "StackPool child ended with signal %d\n", WTERMSIG(status));
	}
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main() {
	unsigned failures = 0;
	for (unsigned capacity : {0u, 1u, 8u}) {
		for (bool guards : {false, true}) {
			const bool passed = isolated(capacity, guards);
			if (!passed) ++failures;
			std::printf("%s cache=%u guards=%u retains only its capacity and reuses stacks without C++ allocation\n",
				passed ? "PASS" : "FAIL", capacity, guards);
		}
	}
	std::printf("STACK_POOL_RESULT checks=6 failures=%u\n", failures);
	return failures ? 1 : 0;
}
