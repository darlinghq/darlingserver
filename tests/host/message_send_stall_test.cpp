// A sendMany() that stops with replies left because of ENOBUFS or ENOMEM has to be retried by a timer: they promise no
// further EPOLLOUT edge on the server socket, and without a retry every client waits for ever for its reply. After
// EAGAIN (a full receiver) the owner waits for the socket to become writable and retryTimeoutMs() sets no time limit.
// ENOBUFS cannot be provoked from a test, so this program replaces sendmmsg() with a function that fails
// on request and sends through the real system call otherwise; src/message.cpp is compiled unchanged.
#include <darlingserver/message.hpp>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

using namespace DarlingServer;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static std::atomic<int> failures_left{0};
static int failure_errno = ENOBUFS;

extern "C" int sendmmsg(int fd, struct mmsghdr* msgvec, unsigned int vlen, int flags) {
	if (failures_left.load() > 0) {
		failures_left--;
		errno = failure_errno;
		return -1;
	}
	return (int)syscall(SYS_sendmmsg, fd, msgvec, vlen, flags);
};

static std::string dir;

static sockaddr_un pathAddr(const std::string& name) {
	sockaddr_un a{};
	a.sun_family = AF_UNIX;
	if ((size_t)std::snprintf(a.sun_path, sizeof(a.sun_path), "%s/%s", dir.c_str(), name.c_str()) >= sizeof(a.sun_path)) {
		std::fprintf(stderr, "socket directory too long for sun_path: %s\n", dir.c_str());
		_exit(2);
	}
	return a;
}

static int boundDgram(const std::string& name) {
	int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	sockaddr_un a = pathAddr(name);
	if (bind(s, (sockaddr*)&a, sizeof(a)) != 0) { std::perror("bind"); _exit(2); }
	return s;
}

static void queueTo(MessageQueue& q, const sockaddr_un& to, char tag) {
	Message m(64, 0);
	std::memset(m.data().data(), tag, m.data().size());
	m.setAddress(Address(to, sizeof(to)));
	q.push(std::move(m));
}

static bool gotTag(int peer, char tag) {
	char buf[128];
	return recv(peer, buf, sizeof(buf), MSG_DONTWAIT) == 64 && buf[0] == tag;
}

int main(int, char** argv) {
	dir = argv[1]; // private directory made by run-host.sh
	int server = boundDgram("server.sock");
	int client = boundDgram("client.sock");
	sockaddr_un clientAddr = pathAddr("client.sock");

	const int errors[] = { ENOBUFS, ENOMEM };
	for (int err : errors) {
		std::string name = err == ENOBUFS ? "[ENOBUFS]" : "[ENOMEM]";
		MessageQueue q;
		queueTo(q, clientAddr, 'a');
		queueTo(q, clientAddr, 'b');
		failure_errno = err;
		failures_left = 1000;
		bool more = true;
		bool threw = false;
		try { more = q.sendMany(server); } catch (...) { threw = true; }
		CHECK(!threw && !more, (name + " sendMany reports that it stopped, without throwing").c_str());
		CHECK(!q.empty(), (name + " both replies stay queued").c_str());
		CHECK(q.retryTimeoutMs() > 0 && q.retryTimeoutMs() <= 10, (name + " the owner is told to try again after a few milliseconds, not to wait for ever").c_str());
		failures_left = 0;
		// the owner's loop: after the timeout it sends again
		more = q.sendMany(server);
		CHECK(more && q.empty(), (name + " the retry delivers the queue").c_str());
		CHECK(gotTag(client, 'a') && gotTag(client, 'b'), (name + " in order, once each").c_str());
		CHECK(q.retryTimeoutMs() == -1, (name + " an empty queue waits without a time limit").c_str());
	}
	{
		// a reply that cannot be sent because the receiver's queue is full
		int slow = boundDgram("slow.sock");
		int small = 4096;
		setsockopt(slow, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
		sockaddr_un slowAddr = pathAddr("slow.sock");
		MessageQueue q;
		for (int i = 0; i < 400; ++i) queueTo(q, slowAddr, 'x');
		bool more = q.sendMany(server);
		CHECK(!more && !q.empty() && q.retryTimeoutMs() == -1, "[EAGAIN] a full receiver queue keeps the replies and leaves the wake-up to EPOLLOUT");
		close(slow);
	}
	std::printf(fails ? "FAILED\n" : "OK\n");
	return fails ? 1 : 0;
};
