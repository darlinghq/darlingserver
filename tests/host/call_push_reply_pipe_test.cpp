// A push_reply call carries the write end of the client's synchronization pipe. Whether the call is
// accepted or rejected, the server must not keep that descriptor open: the client thread blocks reading
// the other end and is released by one byte (accepted) or by EOF (rejected).
// Body of Call::callFromMessage is the real one (extracted from src/call.cpp); the types are stand-ins.
#include "call_stubs.hpp"
#include CALL_FROM_MESSAGE_INC

using namespace DarlingServer;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

// process: kernel pid 500, namespace pid 100, thread 101
static void reset() {
	procs.m.clear(); threads.m.clear();
	auto p = std::make_shared<Process>(500, 100, Process::Architecture::x86_64, -1);
	procs.m[100] = p;
	threads.m[101] = std::make_shared<Thread>(p, 101, nullptr);
}

static Message pushReply(pid_t kernelPid, int writeEnd, uint64_t replySize = 16) {
	Message m;
	m.bytes.resize(sizeof(dserver_rpc_call_push_reply_t));
	auto c = reinterpret_cast<dserver_rpc_call_push_reply_t*>(m.bytes.data());
	c->header.number = dserver_callnum_push_reply;
	c->header.pid = 100;
	c->header.tid = 101;
	c->reply_size = replySize;
	m.kernelPid = kernelPid;
	m.fds = {writeEnd};
	return m;
}

static bool threw(Message m) {
	try { Call::callFromMessage(std::move(m)); return false; } catch (const std::exception&) { return true; }
}

// what the client's read of the pipe sees: 1 = a byte, 0 = EOF, -1 = would block (a write end is still open)
static int clientRead(int readEnd) {
	char c;
	ssize_t n = read(readEnd, &c, 1);
	return n < 0 ? -1 : (int)n;
}

int main(int, char**) {
	int p[2];

	// rejected: no interrupt is in progress on the thread
	reset();
	if (pipe2(p, O_NONBLOCK | O_CLOEXEC) != 0) return 2;
	CHECK(threw(pushReply(500, p[1])), "push_reply outside an interrupt is rejected");
	CHECK(clientRead(p[0]) == 0, "the client sees EOF: the server closed its copy of the pipe");
	close(p[0]);

	// rejected: kernel pid mismatch
	reset();
	if (pipe2(p, O_NONBLOCK | O_CLOEXEC) != 0) return 2;
	CHECK(threw(pushReply(999, p[1])), "push_reply with a mismatched kernel pid is rejected");
	CHECK(clientRead(p[0]) == 0, "the client sees EOF after a pid mismatch");
	close(p[0]);

	// accepted: an interrupt is in progress, the byte is written and the pipe closed
	reset();
	threads.m[101]->_interrupts.push({});
	if (pipe2(p, O_NONBLOCK | O_CLOEXEC) != 0) return 2;
	CHECK(!threw(pushReply(500, p[1])), "push_reply during an interrupt is accepted");
	CHECK(threads.m[101]->_interrupts.top().savedReplies.size() == 1, "the reply is saved on the interrupt");
	CHECK(clientRead(p[0]) == 1, "the client receives its byte");
	CHECK(clientRead(p[0]) == 0, "and then EOF: the server closed the pipe");
	close(p[0]);

	// a second reply pushed during the same interrupt (e.g. the client was waiting for the reply to interrupt_exit
	// when the next signal arrived, and then also saw the reply to the call the first signal interrupted)
	// is kept as well, after the first one
	if (pipe2(p, O_NONBLOCK | O_CLOEXEC) != 0) return 2;
	CHECK(!threw(pushReply(500, p[1], 24)), "a second push_reply during the same interrupt is accepted");
	{
		auto& saved = threads.m[101]->_interrupts.top().savedReplies;
		CHECK(saved.size() == 2, "both replies are saved");
		CHECK(saved.size() == 2 && saved[0].bytes.size() == 16 && saved[1].bytes.size() == 24, "in the order they were pushed");
	}
	CHECK(clientRead(p[0]) == 1, "the client receives its byte for the second push");
	close(p[0]);

	// a call number this server does not know, from a client built for a newer one
	reset();
	{
		auto& sent = Server::sharedInstance().sent;
		auto unknown = [](uid_t uid) {
			Message m;
			m.bytes.resize(sizeof(dserver_rpc_callhdr_t));
			auto header = reinterpret_cast<dserver_rpc_callhdr_t*>(m.bytes.data());
			header->number = 0x7ffffff0;
			header->pid = 100;
			header->tid = 101;
			m.kernelPid = 500;
			m.kernelUid = uid;
			m.addr = "client";
			return m;
		};
		CHECK(!threw(unknown(getuid())), "an unknown call number is not dropped");
		CHECK(sent.size() == 1 && sent[0].bytes.size() == sizeof(dserver_rpc_replyhdr_t) && sent[0].addr == "client", "its client gets a reply");
		auto reply = sent.empty() ? nullptr : reinterpret_cast<dserver_rpc_replyhdr_t*>(sent[0].bytes.data());
		CHECK(reply && reply->number == 0x7ffffff0 && reply->code == -ENOSYS, "which says ENOSYS");
		CHECK(threw(unknown(getuid() + 1)) && sent.size() == 1, "another user's gets none");
	}

	std::printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
	return fails != 0;
}
