// A kqchan's outbox, like the server's, is left with replies when sendmmsg() fails with ENOBUFS or ENOMEM, and those
// errors promise no writable event on the channel's socket. Without a retry timer the client waits for ever for the
// reply. This runs the real Kqchan::setup() and send methods, cut out of src/kqchan.cpp, with the real MessageQueue,
// Monitor and monitor registry, a native epoll loop that dispatches like Server::start(), and a sendmmsg() that fails
// on request. Everything else of Kqchan is a stand-in.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <unistd.h>

// GCC also reports the existing constructor-order warning at these member declarations
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wreorder"
#include <darlingserver/kqchan.hpp>
#pragma GCC diagnostic pop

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

static DarlingServer::Log kqchanLog("kqchan");

namespace DarlingServer {

class Process {
public:
	int unregistered = 0;
	void unregisterKqchan(std::shared_ptr<Kqchan>) { unregistered++; }
};

// stand-in for the Server: the production container and lock types for the monitor registry (the real methods are
// included below), and the dispatch of Server::start()
class Server {
public:
	int _epollFD = epoll_create1(EPOLL_CLOEXEC);
	int _wakeupFD = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	std::vector<std::shared_ptr<Monitor>> _monitors, _monitorsWaitingToDie;
	std::mutex _monitorsLock;
	int dispatched = 0; // callbacks run by pumpUntil()

	static Server& sharedInstance() {
		static Server server;
		return server;
	}

	void addMonitor(std::shared_ptr<Monitor>);
	void removeMonitor(std::shared_ptr<Monitor>);

	size_t monitorCount() {
		std::scoped_lock lock(_monitorsLock);
		return _monitors.size();
	}

	// runs the event loop until done() or the time limit; returns whether done() became true
	template<class F>
	bool pumpUntil(F done, int limitMs) {
		auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(limitMs);
		for (;;) {
			if (done()) {
				return true;
			}
			auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
			if (left <= 0) {
				return false;
			}
			struct epoll_event events[16];
			int ret = epoll_wait(_epollFD, events, 16, (int)std::min<long long>(left, 5));
			for (int i = 0; i < ret; ++i) {
				std::shared_ptr<Monitor> alive;
				{
					std::scoped_lock lock(_monitorsLock);
					for (const auto& monitor: _monitors) {
						if (monitor.get() == events[i].data.ptr) {
							alive = monitor;
						}
					}
				}
				if (alive) {
					dispatched++;
					alive->_callback(alive, static_cast<Monitor::Event>(events[i].events & (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP)));
				}
			}
		}
	}
};

Kqchan::Kqchan(std::shared_ptr<DarlingServer::Process> process): _debugID(0), _process(process) {};
Kqchan::~Kqchan() {};
uintptr_t Kqchan::_idForProcess() const { return 0; };
void Kqchan::_processMessages() {};
std::shared_ptr<Kqchan> Kqchan::sharedFromRoot() { return nullptr; };
void Kqchan::logToStream(Log::Stream& stream) const { stream << "[kq]"; };

}; // namespace DarlingServer

DarlingServer::Log::Stream& DarlingServer::Log::Stream::operator<<(const Loggable& loggable) {
	loggable.logToStream(*this);
	return *this;
};

using namespace DarlingServer;

#include MONITOR_REGISTRATION_INC
#include KQCHAN_SEND_INC

class TestChannel: public Kqchan, public std::enable_shared_from_this<TestChannel> {
public:
	TestChannel(std::shared_ptr<DarlingServer::Process> process): Kqchan(process) {}
	std::shared_ptr<Kqchan> sharedFromRoot() override { return shared_from_this(); }
	int open() { return setup(); }
	void send(char tag) {
		Message m(64, 0);
		std::memset(m.data().data(), tag, m.data().size());
		_outbox.push(std::move(m));
	}
	size_t queued() { return _outbox.empty() ? 0 : 1; }
};

static bool gotTag(int peer, char tag) {
	char buf[128];
	return recv(peer, buf, sizeof(buf), MSG_DONTWAIT) == 64 && buf[0] == tag;
}

static int openDescriptors() {
	return std::distance(std::filesystem::directory_iterator("/proc/self/fd"), std::filesystem::directory_iterator());
}

static int readable(int fd) {
	return recv(fd, nullptr, 0, MSG_PEEK | MSG_DONTWAIT | MSG_TRUNC) >= 0;
}

int main() {
	Server& server = Server::sharedInstance();
	if (server._epollFD < 0 || server._wakeupFD < 0) {
		std::perror("epoll/eventfd");
		return 2;
	}

	const int errors[] = { ENOBUFS, ENOMEM };
	for (int err : errors) {
		std::string name = err == ENOBUFS ? "[ENOBUFS]" : "[ENOMEM]";
		auto process = std::make_shared<Process>();
		auto channel = std::make_shared<TestChannel>(process);
		int peer = channel->open();
		// the monitor's first events (the socket is writable from the start) are not the writable edge this test is about
		server.pumpUntil([] { return false; }, 20);
		CHECK(server.monitorCount() == 1, (name + " a healthy channel watches only its socket").c_str());

		failure_errno = err;
		failures_left = 1000;
		channel->send('a');
		channel->send('b');
		failures_left = 0; // the next send works, if anything makes one
		bool delivered = server.pumpUntil([&] { return readable(peer); }, 1000);
		CHECK(delivered, (name + " the replies left in the outbox are sent again without a writable event").c_str());
		server.pumpUntil([&] { return false; }, 20);
		CHECK(gotTag(peer, 'a') && gotTag(peer, 'b'), (name + " in order, once each").c_str());
		CHECK(channel->queued() == 0, (name + " the outbox is empty").c_str());

		// a retry that fails again waits for the next one
		failures_left = 4;
		channel->send('c');
		delivered = server.pumpUntil([&] { return readable(peer); }, 1000);
		CHECK(delivered && gotTag(peer, 'c') && failures_left == 0, (name + " repeated failures are retried until the reply goes out").c_str());

		// nothing more is due: the timer was read and not re-armed, so it does not keep firing
		// (reading the replies above made the socket's own writable edge fire; let that pass first)
		server.pumpUntil([] { return false; }, 20);
		int before = server.dispatched;
		server.pumpUntil([] { return false; }, 50);
		CHECK(server.dispatched == before, (name + " an expired timer stays quiet once the outbox is empty").c_str());

		// the peer hangs up: neither monitor is left, and the process forgets the channel
		close(peer);
		server.pumpUntil([&] { return process->unregistered > 0; }, 1000);
		CHECK(process->unregistered == 1 && server.monitorCount() == 0, (name + " a hung-up peer removes the channel's monitors").c_str());
	}

	{
		// a peer that does not read: the socket is full (EAGAIN), which waits for the writable edge, not for a timer
		auto process = std::make_shared<Process>();
		auto channel = std::make_shared<TestChannel>(process);
		int peer = channel->open();
		server.pumpUntil([] { return false; }, 20);
		failures_left = 0;
		for (int i = 0; i < 3000 && channel->queued() == 0; ++i) {
			channel->send('x');
		}
		channel->send('x'); // one more while it is full
		server.pumpUntil([] { return false; }, 50);
		CHECK(channel->queued() == 1 && server.monitorCount() == 1, "[EAGAIN] a full socket keeps the outbox and makes no retry timer");
		close(peer);
		server.pumpUntil([&] { return process->unregistered > 0; }, 1000);
		CHECK(process->unregistered == 1 && server.monitorCount() == 0, "[EAGAIN] a hung-up peer still removes the monitor");
	}

	{
		// the channel is freed (its process died) before its peer hangs up: the monitor and the socket must not stay
		server._monitorsWaitingToDie.clear(); // as the server does after each round
		int descriptors = openDescriptors();
		auto channel = std::make_shared<TestChannel>(std::make_shared<Process>());
		int peer = channel->open();
		server.pumpUntil([] { return false; }, 20);
		channel.reset();
		close(peer);
		server.pumpUntil([&] { return server.monitorCount() == 0; }, 1000);
		server._monitorsWaitingToDie.clear();
		CHECK(server.monitorCount() == 0, "[freed] a hung-up peer removes the monitor of a channel that is gone");
		CHECK(openDescriptors() == descriptors, "[freed] the channel's socket is closed");
	}

	std::printf(fails ? "FAILED\n" : "OK\n");
	return fails ? 1 : 0;
};
