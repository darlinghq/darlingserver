// A process first seen through a fork child's check-in must be created as a fork child, so that its
// task keeps the parent's architecture whatever architecture the child reports in the call header.
// Body of Call::callFromMessage is the real one (extracted from src/call.cpp); the types are stand-ins.
#include "call_stubs.hpp"
#include <cstdlib>
#include <new>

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

#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static Message checkin(pid_t pid, bool isFork, pid_t parentPid = 0) {
	Message m;
	m.bytes.resize(sizeof(dserver_rpc_call_checkin_t));
	auto call = reinterpret_cast<dserver_rpc_call_checkin_t*>(m.bytes.data());
	call->header.number = dserver_callnum_checkin;
	call->body.abi = dserver_rpc_checkin_abi;
	call->header.pid = pid;
	call->header.tid = pid;
	call->body.lifetime_listener_pipe = -1;
	call->body.is_fork = isFork;
	call->body.parent_pid = parentPid;
	m.kernelPid = pid + 400; m.addr = "sender";
	return m;
}

static Message dummy(pid_t pid) {
	Message m;
	m.bytes.resize(64);
	auto h = reinterpret_cast<dserver_rpc_callhdr_t*>(m.bytes.data());
	h->number = dserver_callnum_dummy; h->pid = pid; h->tid = pid;
	m.kernelPid = pid + 400; m.addr = "sender";
	return m;
}

// the stand-in call table has no Checkin call, so building it throws after the process is registered
static void send(Message m) {
	try { Call::callFromMessage(std::move(m)); } catch (const std::exception&) {}
}

static void lifetimeOwnership() {
	procs.m.clear(); threads.m.clear();
	int nativePipe[2];
	if (pipe(nativePipe) != 0) throw std::runtime_error("native lifetime pipe");
	FD reader(nativePipe[0]), writer(nativePipe[1]);
	auto withLifetime = [&](pid_t pid, int& submitted) {
		auto message = checkin(pid, true);
		submitted = dup(reader.fd());
		if (submitted < 0) throw std::runtime_error("duplicate caller lifetime descriptor");
		message.fds.push_back(submitted);
		reinterpret_cast<dserver_rpc_call_checkin_t*>(message.bytes.data())->body.lifetime_listener_pipe = 0;
		return message;
	};
	int submitted = -1;
	send(withLifetime(701, submitted));
	CHECK(procs.m.count(701) && procs.m[701]->lifetime.fd() == submitted && fcntl(submitted, F_GETFD) >= 0,
		"the actual Call factory transfers its extracted lifetime descriptor into the Process owner");
	threads.m.clear(); procs.m.clear();
	CHECK(fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"removing the constructed Process closes the transferred lifetime descriptor");

	allocationFailureObserved = false;
	Message::afterDescriptorExtract = [](int) { failNextAllocation = true; };
	send(withLifetime(702, submitted));
	Message::afterDescriptorExtract = nullptr;
	failNextAllocation = false;
	bool closed = fcntl(submitted, F_GETFD) < 0 && errno == EBADF;
	CHECK(allocationFailureObserved && !procs.m.count(702) && closed, "Process allocation failure after Message extraction closes the transferred descriptor");
	if (!closed) close(submitted); // isolate the unchanged historical factory's leak

	Process::constructionFailureObserved = false;
	Process::failConstruction = true;
	send(withLifetime(703, submitted));
	Process::failConstruction = false;
	CHECK(Process::constructionFailureObserved && !procs.m.count(703) && fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"the existing constructor-error path releases the supplied lifetime owner");
	Server::monitoringFailureObserved = false;
	Server::failMonitoring = true;
	send(withLifetime(704, submitted));
	Server::failMonitoring = false;
	CHECK(Server::monitoringFailureObserved && !procs.m.count(704) && fcntl(submitted, F_GETFD) < 0 && errno == EBADF,
		"simulated monitor setup failure releases the completed lifetime owner");
	CHECK(fcntl(reader.fd(), F_GETFD) >= 0 && fcntl(writer.fd(), F_GETFD) >= 0,
		"all failure paths preserve the independent native pipe endpoints");
}

int main(int, char**) {
	procs.m.clear(); threads.m.clear();

	send(checkin(100, true));
	CHECK(procs.m.count(100) && procs.m[100]->_forkChild, "a fork child's check-in creates the process as a fork child");

	send(checkin(200, false));
	CHECK(procs.m.count(200) && !procs.m[200]->_forkChild, "a check-in after exec creates the process as no fork child");

	send(checkin(400, true, 100));
	CHECK(procs.m.count(400) && procs.m[400]->_forkParentNSID == 100, "a fork child's check-in hands the process the parent it names");

	send(dummy(300));
	CHECK(procs.m.count(300) && !procs.m[300]->_forkChild, "another first call creates the process as no fork child");

	lifetimeOwnership();

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
