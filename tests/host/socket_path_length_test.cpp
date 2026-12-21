// Runs checkSocketPathLength() of src/server.cpp, cut out by tests/host/extract-static.sh into the file
// named by SOCKET_PATH_LENGTH_INC: a socket path of up to 107 bytes is accepted, a longer one is
// refused with an error that names the path, its length and the limit, and a path at the limit
// binds to the name given (a longer one would be cut by strncpy() and chmod() would fail on the full name).
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace DarlingServer { void checkSocketPathLength(const std::string& path); }

#include SOCKET_PATH_LENGTH_INC

static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static std::string errorFor(const std::string& path) {
	try {
		DarlingServer::checkSocketPathLength(path);
	} catch (const std::runtime_error& e) {
		return e.what();
	}
	return "";
}

int main(int argc, char** argv) {
	const size_t limit = sizeof(((struct sockaddr_un*)nullptr)->sun_path) - 1;
	const std::string dir = argc > 1 ? argv[1] : "/tmp";
	auto pathOfSize = [&](size_t n) { return dir + "/" + std::string(n - dir.size() - 1, 'a'); };

	CHECK(errorFor(pathOfSize(limit - 1)).empty(), "path of limit-1 bytes is accepted");
	CHECK(errorFor(pathOfSize(limit)).empty(), "path of limit bytes is accepted");
	std::string over = pathOfSize(limit + 1);
	std::string msg = errorFor(over);
	CHECK(!msg.empty(), "path of limit+1 bytes is refused");
	CHECK(msg.find(over) != std::string::npos, "error names the path");
	CHECK(msg.find(std::to_string(limit + 1) + " bytes") != std::string::npos, "error names the length");
	CHECK(msg.find(std::to_string(limit) + "-byte limit") != std::string::npos, "error names the limit");

	std::string longest = pathOfSize(limit);
	int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, longest.c_str(), longest.size());
	int rc = bind(fd, (struct sockaddr*)&addr, sizeof(addr));
	CHECK(rc == 0 && access(longest.c_str(), F_OK) == 0, "path of limit bytes binds under its full name");
	unlink(longest.c_str());
	close(fd);
	return fails ? 1 : 0;
}
