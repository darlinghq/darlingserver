// A guest built from another tree is killed at its checkin, before anything is registered for it,
// and the server ends when that guest is its launchd. Call::callFromMessage and rejectForeignGuest are the real
// ones (extracted from src/call.cpp); the types and the call numbers are stand-ins.
#include <cstdlib>
#include <cstring>
#include <sys/wait.h>
#include "call_stubs.hpp"
#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static Message msg(uint32_t number, pid_t kernelPid, size_t size = sizeof(dserver_rpc_call_checkin_t), uint32_t abi = dserver_rpc_checkin_abi) {
	dserver_rpc_call_checkin_t call;
	std::memset(&call, 0, sizeof(call));
	call.header.number = number;
	call.header.pid = 300; call.header.tid = 300;
	call.body.lifetime_listener_pipe = -1;
	call.body.abi = abi;

	Message m;
	m.bytes.resize(size);
	std::memcpy(m.bytes.data(), &call, std::min(size, sizeof(call)));
	m.kernelPid = kernelPid; m.addr = "sender";
	return m;
}

// the checkin of an earlier build
static Message foreignCheckin(pid_t kernelPid) {
	return msg(dserver_callnum_checkin, kernelPid, sizeof(dserver_rpc_call_checkin_t), 0);
}

// a call that gets to the stand-in construction table, or past a missing check, may throw
static void deliver(Message m) {
	try { Call::callFromMessage(std::move(m)); } catch (const std::exception&) {}
}

// whether the message is dropped, its sender alone signalled and nothing registered for it
static bool rejected(Message m) {
	killed.clear(); procs.m.clear(); threads.m.clear();
	pid_t sender = m.kernelPid;
	try {
		if (Call::callFromMessage(std::move(m)))
			return false;
	} catch (const std::exception&) {
		return false;
	}
	return killed == std::vector<pid_t>{sender} && procs.m.empty() && threads.m.empty();
}

static pid_t victim(const std::function<void()>& become = [] {}) {
	pid_t pid = fork();
	if (pid < 0) {
		std::perror("fork");
		std::exit(1);
	}
	if (pid == 0) {
		// one the server leaves alive ends by itself, so that a failure does not hang the test
		alarm(3);
		become();
		pause();
		_exit(0);
	}
	return pid;
}

// a victim whose argv[0] is `name`, once it runs under that name
static pid_t namedVictim(const std::string& name) {
	int ready[2];
	if (pipe(ready) != 0) {
		std::perror("pipe");
		std::exit(1);
	}
	pid_t pid = victim([&] {
		dup2(ready[1], STDOUT_FILENO);
		execl("/proc/self/exe", name.c_str(), "victim", (char*)nullptr);
	});
	close(ready[1]);
	char byte;
	if (read(ready[0], &byte, 1) != 1)
		std::printf("FAIL the named victim did not start\n"), fails++;
	close(ready[0]);
	return pid;
}

static bool killedBySigkill(pid_t pid) {
	int status = 0;
	return waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
}

// the exit status of a server, run in a child, that gets a foreign checkin from `sender`
static int serverStatus(pid_t launchd, pid_t sender) {
	std::fflush(stdout);
	pid_t server = fork();
	if (server == 0) {
		Server::sharedInstance().launchd = launchd;
		deliverSignals = true;
		deliver(foreignCheckin(sender));
		_exit(0);
	}
	int status = 0;
	waitpid(server, &status, 0);
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int main(int argc, char** argv) {
	if (argc > 1 && std::strcmp(argv[1], "victim") == 0) {
		if (write(STDOUT_FILENO, "", 1) == 1)
			pause();
		return 0;
	}
	// so that the lines so far survive a test that dies
	std::setvbuf(stdout, nullptr, _IOLBF, 0);

	CHECK(rejected(msg(dserver_callnum_checkin, 700, sizeof(dserver_rpc_call_checkin_t), 0)),
		"a full-size checkin with zeros where the abi is (an earlier build) is rejected");
	CHECK(rejected(msg(dserver_callnum_checkin, 700, sizeof(dserver_rpc_call_checkin_t), 0x7ffd1234)),
		"... and one with leftover bytes there");
	CHECK(rejected(msg(dserver_callnum_checkin, 700, sizeof(dserver_rpc_call_checkin_t) - 8)), "a shorter checkin is rejected");
	CHECK(rejected(msg(dserver_callnum_checkin, 700, sizeof(dserver_rpc_call_checkin_t) + 8)), "a longer checkin is rejected");

	killed.clear(); procs.m.clear(); threads.m.clear();
	deliver(msg(dserver_callnum_checkin, 700));
	CHECK(procs.m.count(300) && killed.empty(), "a checkin of this build is accepted");

	auto foreignUid = msg(dserver_callnum_checkin, 700, sizeof(dserver_rpc_call_checkin_t), 0);
	foreignUid.kernelUid = getuid() + 1;
	bool threw = false;
	try { Call::callFromMessage(std::move(foreignUid)); } catch (const std::exception&) { threw = true; }
	CHECK(threw && killed.empty(), "another user's process is not signalled");

	killed.clear();
	deliver(foreignCheckin(1));
	deliver(foreignCheckin(getpid()));
	deliver(foreignCheckin(0));
	CHECK(killed.empty(), "pid 1, the server itself and pid 0 are never signalled");

	pid_t named = namedVictim("evil\nname\x1b[2J" + std::string(80, 'a'));
	errorLog.str("");
	deliverSignals = true;
	deliver(foreignCheckin(named));
	deliverSignals = false;
	CHECK(errorLog.str().find("(evil?name?[2J" + std::string(51, 'a') + ")") != std::string::npos,
		"the logged program name is cut to 64 characters and has no control characters");
	CHECK(killedBySigkill(named), "... and that guest ends by SIGKILL");

	pid_t guest = victim();
	CHECK(serverStatus(-1, guest) == 0, "the server goes on after killing a guest");
	CHECK(killedBySigkill(guest), "... which ends by SIGKILL");

	pid_t launchd = victim();
	CHECK(serverStatus(launchd, launchd) == 1, "the server ends with status 1 when the guest is its launchd");
	CHECK(killedBySigkill(launchd), "... after killing it");

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
