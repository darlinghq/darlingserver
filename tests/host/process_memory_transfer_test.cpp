// Exercise the real Process memory methods using Linux's own process_vm calls.
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>
#include <vector>

namespace DarlingServer {
struct Log {
	explicit Log(const char*) {}
	Log& error() { return *this; }
	Log& debug() { return *this; }
	template<typename T> Log& operator<<(const T&) { return *this; }
	int endLog = 0;
};

struct Process {
	bool isDead() const { return false; }
	pid_t id() const { return getpid(); }
	pid_t nsid() const { return id(); }
	bool _readOrWriteMemory(bool write, uintptr_t address, void* buffer, size_t length, int* error) const;
	bool readMemory(uintptr_t address, void* buffer, size_t length, int* error) const;
	bool writeMemory(uintptr_t address, const void* buffer, size_t length, int* error) const;
};
}

#include PROCESS_MEMORY_INC

#define CHECK(condition) do { \
	if (!(condition)) { \
		std::fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
		return 1; \
	} \
} while (0)

int main() {
	const size_t page = sysconf(_SC_PAGESIZE);
	void* mapping = mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(mapping != MAP_FAILED);
	auto* memory = static_cast<unsigned char*>(mapping);
	CHECK(mprotect(memory + page, page, PROT_NONE) == 0);
	const auto address = reinterpret_cast<uintptr_t>(mapping);

	DarlingServer::Process process;
	std::vector<unsigned char> buffer(2 * page, 0);
	std::memset(memory, 42, page);
	int error = -1;
	CHECK(process.readMemory(address, buffer.data(), page, &error) && error == 0);
	CHECK(buffer.front() == 42 && buffer[page - 1] == 42);
	CHECK(!process.readMemory(address, buffer.data(), buffer.size(), &error) && error == EFAULT);
	CHECK(!process.readMemory(address + page, buffer.data(), 1, &error) && error == EFAULT);

	buffer.assign(2 * page, 17);
	CHECK(!process.writeMemory(address, buffer.data(), buffer.size(), &error) && error == EFAULT);
	CHECK(memory[0] == 17 && memory[page - 1] == 17);
	buffer[0] = 9;
	CHECK(process.writeMemory(address, buffer.data(), page, &error) && error == 0);
	CHECK(memory[0] == 9);
	CHECK(munmap(mapping, 2 * page) == 0);
	return 0;
}
