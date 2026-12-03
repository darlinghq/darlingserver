// Log levels in src/logging.cpp (compiled unchanged against tests/host/logging-stubs): Log::enabled
// reports the DSERVER_LOG_LEVEL cutoff, and a stream for a dropped level does not format anything,
// so a Loggable written to it is never asked to describe itself and nothing reaches the log file.
// Implicit flushing is best effort; explicit flush exceptions and active exceptions still propagate.
#include <darlingserver/logging.hpp>
#include <darlingserver/server.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <fstream>
#include <new>
#include <sstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

static bool refuseAllocation = false;
static unsigned rejectedAllocations = 0;
void* operator new(std::size_t size) {
	if (refuseAllocation) {
		++rejectedAllocations;
		throw std::bad_alloc();
	}
	if (void* result = std::malloc(size ? size : 1)) return result;
	throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }

using namespace DarlingServer;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static std::string prefixDir;

Server& Server::sharedInstance() {
	static Server server;
	return server;
}

std::string Server::prefix() const {
	return prefixDir;
}

struct CountingLoggable: public Loggable {
	mutable int calls = 0;
	const char* text;
	CountingLoggable(const char* text): text(text) {}
	void logToStream(Log::Stream& stream) const override {
		++calls;
		stream << text;
	}
};

struct CountingValue {
	mutable int calls = 0;
};

static std::ostream& operator<<(std::ostream& os, const CountingValue& value) {
	++value.calls;
	return os << "counted-value";
}

static std::string logContents() {
	std::ifstream in(prefixDir + "/private/var/log/dserver.log");
	std::stringstream ss;
	ss << in.rdbuf();
	return ss.str();
}

enum class FlushFailure { Implicit, Explicit, Unwinding };
struct UnwindMarker { int value; };

static bool flushFailureSurvives(Log& log, FlushFailure mode) {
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
		rejectedAllocations = 0;
		try {
			{
				auto stream = log.info();
				stream << "A message longer than a small-string buffer, so copying the pending diagnostic during flush requires an allocation.";
				refuseAllocation = true;
				if (mode == FlushFailure::Explicit) stream << log.endLog;
				if (mode == FlushFailure::Unwinding) throw UnwindMarker{42};
			}
			passed = mode == FlushFailure::Implicit;
		} catch (const std::bad_alloc&) {
			passed = mode == FlushFailure::Explicit;
		} catch (const UnwindMarker& marker) {
			passed = mode == FlushFailure::Unwinding && marker.value == 42;
		} catch (...) {
		}
		refuseAllocation = false;
		std::_Exit(passed && rejectedAllocations > 0 ? 0 : 1);
	}
	int status = 0;
	pid_t waited;
	do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
	if (waited != child) {
		std::perror("waitpid");
		return false;
	}
	if (WIFSIGNALED(status)) {
		std::fprintf(stderr, "Log flush child ended with signal %d\n", WTERMSIG(status));
	} else if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
		std::fprintf(stderr, "Log flush child exited with status %d\n", WEXITSTATUS(status));
	}
	return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(int, char** argv) {
	prefixDir = argv[1];
	setenv("DSERVER_LOG_LEVEL", "info", 1);

	Log log("test");

	CHECK(!log.enabled(Log::Type::Debug), "debug messages are disabled at level info");
	CHECK(log.enabled(Log::Type::Info), "info messages are enabled at level info");
	CHECK(log.enabled(Log::Type::Warning), "warning messages are enabled at level info");
	CHECK(log.enabled(Log::Type::Error), "error messages are enabled at level info");

	CountingLoggable dropped("dropped-loggable");
	CountingValue droppedValue;
	log.debug() << "dropped-text " << droppedValue << dropped << log.endLog;
	CHECK(dropped.calls == 0, "a Loggable written to a disabled level is not formatted");
	CHECK(droppedValue.calls == 0, "a value written to a disabled level is not formatted");

	CountingLoggable kept("kept-loggable");
	CountingValue keptValue;
	log.info() << "kept-text " << keptValue << " " << kept << log.endLog;
	CHECK(kept.calls == 1, "a Loggable written to an enabled level is formatted once");
	CHECK(keptValue.calls == 1, "a value written to an enabled level is formatted once");

	{
		auto stream = log.info();
		stream << "implicit-flush-message";
	}
	auto contents = logContents();
	CHECK(contents.find("kept-text counted-value kept-loggable") != std::string::npos, "the enabled message reaches the log file");
	CHECK(contents.find("dropped") == std::string::npos, "the disabled message does not reach the log file");
	CHECK(contents.find("implicit-flush-message") != std::string::npos, "a successful implicit flush reaches the log file");
	CHECK(flushFailureSurvives(log, FlushFailure::Implicit), "an implicit flush allocation failure does not terminate destruction");
	CHECK(flushFailureSurvives(log, FlushFailure::Explicit), "an explicit flush exception propagates despite a failed destructor flush");
	CHECK(flushFailureSurvives(log, FlushFailure::Unwinding), "an active exception survives a failed destructor flush");

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
