// Stand-in types for Call::callFromMessage (included by call_*_test.cpp before the extracted function).
// Message, Process, Thread and the registries record what the real function does to them.
// Descriptor ownership uses the production FD class.
#pragma once
#include <darlingserver/utility.hpp>
#include <darlingserver/rpc-ring.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <atomic>
#include <optional>
#include <ostream>
#include <shared_mutex>
#include <sstream>
#include <queue>
#include <stack>
#include <stdexcept>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

#define DSERVER_CALL_UNMANAGED_FLAG 0x80000000U
#define dserver_rpc_checkin_abi 0x1badab1eU
enum : uint32_t { dserver_callnum_checkin = 1, dserver_callnum_dummy = 2, dserver_callnum_sigprocess = 4, dserver_callnum_host_self_trap = 5, dserver_callnum_s2c = 0xdead, dserver_callnum_push_reply = 0xbadca11, dserver_callnum_dbg = 0x80000003U };
#define DSERVER_VALID_CALLNUM_CASES case dserver_callnum_checkin: case dserver_callnum_dummy: case dserver_callnum_sigprocess: case dserver_callnum_host_self_trap: case dserver_callnum_dbg:
#define DSERVER_CONSTRUCT_CASES CALL_CASE(dummy, DummyCall) CALL_CASE(sigprocess, SigprocessCall) CALL_CASE(host_self_trap, HostSelfCall) CALL_CASE(dbg, DbgCall)

typedef struct { uint32_t number; pid_t pid; pid_t tid; uint32_t architecture; } dserver_rpc_callhdr_t;
typedef struct { dserver_rpc_callhdr_t header; struct { int lifetime_listener_pipe; uint64_t stack_hint; bool is_fork; int parent_pid; uint32_t abi; } body; } dserver_rpc_call_checkin_t;
typedef struct { dserver_rpc_callhdr_t header; } dserver_rpc_call_dummy_t;
typedef struct { dserver_rpc_callhdr_t header; } dserver_rpc_call_host_self_trap_t;
typedef struct { dserver_rpc_callhdr_t header; } dserver_rpc_call_dbg_t;
// the sigprocess call as scripts/generate-rpc-wrappers.py lays it out
typedef struct { dserver_rpc_callhdr_t header; struct {
	int32_t bsd_signal_number, linux_signal_number, sender_pid, code;
	uint64_t signal_address __attribute__((aligned(8)));
	uint64_t thread_state __attribute__((aligned(8)));
	uint64_t float_state __attribute__((aligned(8)));
	uint64_t exception_fault_address __attribute__((aligned(8)));
	uint32_t exception_trapno, exception_err;
	bool has_exception_state;
} body; } dserver_rpc_call_sigprocess_t;
typedef struct { dserver_rpc_callhdr_t header; uint64_t reply; uint64_t reply_size; } dserver_rpc_call_push_reply_t;

// The made-up pids of the tests may belong to real processes: a signal is only recorded unless a test asks.
static std::vector<pid_t> killed;
static bool deliverSignals = false;
static int recordKill(pid_t pid, int signal) {
	killed.push_back(pid);
	// never to a group or to every process (0, -1), whatever the code under test does
	return deliverSignals && pid > 1 ? kill(pid, signal) : 0;
}
#define kill(pid, signal) recordKill(pid, signal)

static const char* dserver_callnum_to_string(uint32_t) { return "call"; }
static void dtape_semaphore_up(void*) {}

struct NullBuf : std::streambuf { int overflow(int c) override { return c; } };
static NullBuf nullBuf;
static std::ostream nullStream(&nullBuf);
static std::ostringstream errorLog;
namespace DarlingServer {
	struct Log {
		enum class Type { Debug = 1, Info = 2, Warning = 3, Error = 4 };
	};
};
struct LogStub {
	bool enabled(DarlingServer::Log::Type) const { return true; }
	std::ostream& debug() const { return nullStream; }
	std::ostream& error() const { return errorLog; }
	static constexpr const char* endLog = "";
};
static LogStub callLog;

namespace DarlingServer {
	using Address = std::string;

	struct Message {
		inline static std::function<void(int)> afterDescriptorExtract;
		std::vector<char> bytes;
		std::vector<int> fds;
		pid_t kernelPid = -1;
		uid_t kernelUid = getuid();
		Address addr;
		Message() = default;
		Message(size_t size, size_t): bytes(size) {}
		Message(Message&& o): bytes(std::move(o.bytes)), fds(std::move(o.fds)), kernelPid(o.kernelPid), addr(o.addr), kernelUid(o.kernelUid) { o.fds.clear(); }
		Message& operator=(Message&& o) { cleanup(); bytes = std::move(o.bytes); fds = std::move(o.fds); o.fds.clear(); kernelPid = o.kernelPid; kernelUid = o.kernelUid; addr = o.addr; return *this; }
		~Message() { cleanup(); }
		void cleanup() { for (int fd : fds) if (fd != -1) close(fd); fds.clear(); }
		std::vector<char>& data() { return bytes; }
		pid_t pid() const { return kernelPid; }
		uid_t uid() const { return kernelUid; }
		const Address& address() const { return addr; }
		void setAddress(Address a) { addr = a; }
		std::vector<int> descriptors() const { std::vector<int> r; for (int fd : fds) if (fd != -1) r.push_back(fd); return r; }
		int extractDescriptorAtIndex(size_t index) {
			for (size_t i = 0, present = 0; i < fds.size(); ++i) {
				if (fds[i] == -1) continue;
				if (present++ != index) continue;
				int fd = fds[i]; fds[i] = -1;
				if (afterDescriptorExtract) afterDescriptorExtract(fd);
				return fd;
			}
			return -1;
		}
		int extractDescriptorAtSlot(size_t slot) {
			if (slot >= fds.size() || fds[slot] == -1) return -1;
			int fd = fds[slot];
			fds[slot] = -1;
			if (afterDescriptorExtract) afterDescriptorExtract(fd);
			return fd;
		}
		void replaceDescriptors(const std::vector<int>& n) { fds = n; }
	};

	struct Process {
		enum class Architecture { x86_64 };
		pid_t _id, _nsid;
		bool _forkChild;
		pid_t _forkParentNSID;
		FD lifetime;
		inline static bool failConstruction = false;
		inline static bool constructionFailureObserved = false;
		using NSID = pid_t;
		Process(pid_t id, pid_t nsid, Architecture, FD pipe, bool forkChild = false, pid_t forkParentNSID = 0):
			_id(id), _nsid(nsid), _forkChild(forkChild), _forkParentNSID(forkParentNSID), lifetime(std::move(pipe)) {
			if (failConstruction) {
				constructionFailureObserved = true;
				throw std::system_error(ESRCH, std::generic_category());
			}
		}
		pid_t id() const { return _id; }
		pid_t nsid() const { return _nsid; }
		bool readMemory(uint64_t, void*, uint64_t) { return true; }
	};

	struct Call;
	struct Thread {
		struct Interrupt { std::deque<Message> savedReplies; };
		std::shared_ptr<Process> _process; pid_t _nsid; Address address;
		std::shared_mutex _rwlock;
		std::optional<Message> _s2cReply;
		std::deque<Message> _pendingSavedReplies;
		void* _s2cReplySempahore = nullptr;
		bool _s2cCallInFlight = false;
		bool _s2cStaleReplyPending = false;
		bool _s2cStaleReplyUsedInterrupt = false;
		size_t _s2cInterruptAbandoned = 0;
		bool _s2cInterruptEntered = false;
		void* _s2cInterruptEnterSemaphore = nullptr;
		void* _s2cInterruptExitSemaphore = nullptr;
		std::shared_ptr<Call> _pendingCall;
		std::stack<Interrupt> _interrupts;
		std::queue<std::shared_ptr<Call>> _pendingInterrupts;
		Thread(std::shared_ptr<Process> p, pid_t nsid, void*): _process(p), _nsid(nsid) {}
		std::shared_ptr<Process> process() const { return _process; }
		pid_t id() const { return _nsid; }
		pid_t nsid() const { return _nsid; }
		void setAddress(Address a) { address = a; }
		void registerWithProcess() {}
		bool rejectPendingCall = false; // as when a competing call is already pending
		void setPendingCall(std::shared_ptr<Call> c) {
			if (rejectPendingCall) throw std::runtime_error("a call is already pending");
			_pendingCall = c;
		}
		size_t _s2cStaleMappingLength = 0;
		bool _s2cStaleMappingReusable = false;
		void _s2cNoteStaleMapping(const Message&, size_t, bool) {}
		static void kernelAsync(std::function<void()>) {}
	};
	inline std::ostream& operator<<(std::ostream& o, const Thread&) { return o; }

	template<class T> struct Registry {
		std::map<pid_t, std::shared_ptr<T>> m;
		std::shared_ptr<T> registerIfAbsent(pid_t id, std::function<std::shared_ptr<T>()> make) {
			if (m.count(id)) return m[id];
			auto t = make();
			if (t) m[id] = t;
			return t;
		}
	};
	static Registry<Process> procs;
	static Registry<Thread> threads;
	static Registry<Process>& processRegistry() { return procs; }
	static Registry<Thread>& threadRegistry() { return threads; }

	struct Server {
		inline static bool failMonitoring = false;
		inline static bool monitoringFailureObserved = false;
		static Server& sharedInstance() { static Server s; return s; }
		pid_t launchd = -1;
		pid_t launchdPID() const { return launchd; }
		void monitorProcess(std::shared_ptr<Process>) {
			if (failMonitoring) {
				monitoringFailureObserved = true;
				throw std::runtime_error("injected monitor registration failure");
			}
		}
	};

	struct Call {
		uint32_t _rpcRingOffer = 0;
		enum class Number { InterruptEnter, Other };
		virtual ~Call() = default;
		Number number() const { return Number::Other; }
		void processCall() {}
		// the reply sent to a call refused before it entered a thread slot
		inline static bool armingRefused = false;
		inline static int basicReply = 0;
		void markArmingRefused() { armingRefused = true; }
		void sendBasicReply(int code) { basicReply = code; }
		static std::shared_ptr<Call> callFromMessage(Message&& requestMessage);
	};
	struct HostSelfCall : Call {
		HostSelfCall(std::shared_ptr<Thread>, dserver_rpc_call_host_self_trap_t*, Message&&) {}
	};
	struct DbgCall : Call {
		DbgCall(std::shared_ptr<Thread>, dserver_rpc_call_dbg_t*, Message&&) {}
	};
	struct DummyCall : Call {
		DummyCall(std::shared_ptr<Thread>, dserver_rpc_call_dummy_t*, Message&&) {}
	};
	struct SigprocessCall : Call {
		dserver_rpc_call_sigprocess_t call;
		SigprocessCall(std::shared_ptr<Thread>, dserver_rpc_call_sigprocess_t* c, Message&&): call(*c) {}
	};
}

