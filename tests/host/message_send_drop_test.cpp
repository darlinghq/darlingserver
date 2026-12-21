// A message that sendMany() drops after a non-retryable errno must tell its owner through its failure callback, and
// the callback must run after the queue's lock is released. This covers the queue half only; the thread that waits for
// the dropped message's answer is not reachable from a host test. sendmmsg() is replaced by a function that fails on
// request and sends through the real system call otherwise; src/message.cpp is compiled unchanged.
#include <darlingserver/message.hpp>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <csignal>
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
static int failure_errno = EPERM;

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

struct Counts {
	int sent = 0;
	int failed = 0;
	int failedErrno = 0;
};

static void queueTo(MessageQueue& q, const sockaddr_un& to, char tag, Counts* counts, bool withFailureCallback = true) {
	Message m(64, 0);
	std::memset(m.data().data(), tag, m.data().size());
	m.setAddress(Address(to, sizeof(to)));
	if (counts) {
		m.setSendNotificationCallback([counts]() { counts->sent++; });
		if (withFailureCallback) {
			m.setSendFailureCallback([counts](int err) { counts->failed++; counts->failedErrno = err; });
		}
	}
	q.push(std::move(m));
}

static bool gotTag(int peer, char tag) {
	char buf[128];
	return recv(peer, buf, sizeof(buf), MSG_DONTWAIT) == 64 && buf[0] == tag;
}

static void onAlarm(int) {
	static const char msg[] = "FAIL timed out (a failure callback ran under the queue's lock?)\n";
	(void)!write(1, msg, sizeof(msg) - 1);
	_exit(1);
};

int main(int, char** argv) {
	signal(SIGALRM, onAlarm);
	alarm(10);
	dir = argv[1]; // private directory made by run-host.sh
	int server = boundDgram("server.sock");
	int client = boundDgram("client.sock");
	sockaddr_un clientAddr = pathAddr("client.sock");

	const int errors[] = { EPERM, ENOENT, ECONNREFUSED };
	for (int err : errors) {
		std::string name = std::string("[") + strerror(err) + "]";
		MessageQueue q;
		Counts head, next;
		queueTo(q, clientAddr, 'a', &head);
		queueTo(q, clientAddr, 'b', &next);
		failure_errno = err;
		failures_left = 1;
		bool more = false;
		bool threw = false;
		try { more = q.sendMany(server); } catch (...) { threw = true; }
		CHECK(!threw && more, (name + " sendMany drops the head message and returns true").c_str());
		CHECK(head.failed == 1 && head.failedErrno == err, (name + " the dropped message's failure callback ran once with the errno").c_str());
		CHECK(head.sent == 0, (name + " the dropped message's success callback did not run").c_str());
		CHECK(next.sent == 1 && next.failed == 0, (name + " the next message succeeded").c_str());
		CHECK(gotTag(client, 'b') && !gotTag(client, 'a'), (name + " the peer got the next message and not the dropped one").c_str());
		CHECK(q.empty(), (name + " the queue is empty").c_str());
	}
	{
		MessageQueue q;
		Counts head, next;
		queueTo(q, clientAddr, 'a', &head, false);
		queueTo(q, clientAddr, 'b', &next);
		failure_errno = EPERM;
		failures_left = 1;
		bool threw = false;
		try { q.sendMany(server); } catch (...) { threw = true; }
		CHECK(!threw && q.empty() && head.sent == 0 && head.failed == 0, "a dropped message without a failure callback is dropped quietly");
		CHECK(gotTag(client, 'b'), "the message after it is still delivered");
	}
	{
		MessageQueue q;
		Counts c;
		queueTo(q, clientAddr, 'a', &c);
		failures_left = 0;
		bool more = q.sendMany(server);
		CHECK(more && q.empty() && c.sent == 1 && c.failed == 0, "a successful send runs the success callback and not the failure callback");
		CHECK(gotTag(client, 'a'), "and the peer gets it");
	}
	{
		// a callback that uses the queue again would deadlock or throw if it ran while sendMany() held the lock
		MessageQueue q;
		Counts next, extra;
		bool reentered = false;
		bool reenterThrew = false;
		Message m(64, 0);
		std::memset(m.data().data(), 'a', m.data().size());
		m.setAddress(Address(clientAddr, sizeof(clientAddr)));
		m.setSendFailureCallback([&](int) {
			try {
				queueTo(q, clientAddr, 'c', &extra);
				q.sendMany(server);
				reentered = true;
			} catch (...) { reenterThrew = true; }
		});
		q.push(std::move(m));
		queueTo(q, clientAddr, 'b', &next);
		failure_errno = EPERM;
		failures_left = 1;
		bool threw = false;
		try { q.sendMany(server); } catch (...) { threw = true; }
		CHECK(!threw && reentered && !reenterThrew, "a failure callback can push to and send the same queue");
		CHECK(q.empty() && next.sent == 1 && extra.sent == 1, "the queue delivered both the queued and the pushed message");
		CHECK(gotTag(client, 'b') && gotTag(client, 'c'), "the peer got both, in order");
	}
	std::printf(fails ? "FAILED\n" : "OK\n");
	return fails ? 1 : 0;
};
