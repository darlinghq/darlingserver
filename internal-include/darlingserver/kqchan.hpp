#ifndef _DARLINGSERVER_KQCHAN_HPP_
#define _DARLINGSERVER_KQCHAN_HPP_

#include <memory>
#include <optional>
#include <deque>

#include <darlingserver/monitor.hpp>
#include <darlingserver/message.hpp>
#include <darlingserver/duct-tape.h>
#include <darlingserver/logging.hpp>

#define NOTE_EXIT        0x80000000U
#define NOTE_FORK        0x40000000U
#define NOTE_EXEC        0x20000000U
#define NOTE_REAP        0x10000000U
#define NOTE_SIGNAL      0x08000000U
#define NOTE_EXITSTATUS  0x04000000U
#define NOTE_EXIT_DETAIL 0x02000000U
#define NOTE_TRACK       0x00000001U
#define NOTE_TRACKERR    0x00000002U
#define NOTE_CHILD       0x00000004U
#define NOTE_PDATAMASK   0x000fffffU
#define NOTE_PCTRLMASK  (~(NOTE_PDATAMASK))

namespace DarlingServer {
	class Process;
	class Thread;

	class Kqchan: public Loggable {
		friend class DarlingServer::Process;

	protected:
		uint64_t _debugID;
		std::weak_ptr<DarlingServer::Process> _process;
		std::shared_ptr<FD> _socket;
		std::shared_ptr<Monitor> _monitor;
		MessageQueue _inbox;
		MessageQueue _outbox;
		bool _canSend = false;
		std::mutex _notificationMutex;
		bool _canSendNotification = true;
		bool _deferNotification = false;
		std::optional<Message> _deferredNotification = std::nullopt;
		std::mutex _sendingMutex;
		uint64_t _notificationCount = 0;
		// one-shot timer that calls _sendQueued() again after ENOBUFS or ENOMEM (see MessageQueue::retryTimeoutMs());
		// made the first time it is needed, guarded by _sendingMutex
		std::shared_ptr<FD> _retryTimer;
		std::shared_ptr<Monitor> _retryMonitor;
		bool _monitoringStopped = false; // see _stopMonitoring(); guarded by _sendingMutex

		Kqchan(std::shared_ptr<DarlingServer::Process> process);

		virtual uintptr_t _idForProcess() const;

		virtual void _processMessages();

		virtual std::shared_ptr<Kqchan> sharedFromRoot();

		void _sendNotification();
		void _sendDeferredNotification();

		/**
		 * Sends the outbox until it is empty or the socket refuses a message. When the socket refused with ENOBUFS
		 * or ENOMEM it arms the retry timer: those errors promise no writable event, so without the timer the
		 * client would wait for ever for what is left in the outbox.
		 */
		void _sendQueued();
		void _armSendRetry(int milliseconds);

		// the peer is gone: stop watching the socket and the retry timer
		void _stopMonitoring(std::shared_ptr<Monitor> socketMonitor);

	public:
		virtual ~Kqchan();

		virtual int setup();

		void logToStream(Log::Stream& stream) const;

		class MachPort;
		class Process;
	};


	class Kqchan::MachPort: public Kqchan, public std::enable_shared_from_this<MachPort> {
	private:
		uint32_t _port;
		uint64_t _receiveBuffer;
		uint64_t _receiveBufferSize;
		uint64_t _savedFilterFlags;
		dtape_kqchan_mach_port_t* _dtapeKqchan = nullptr;
		std::weak_ptr<MachPort>* _notifyContext = nullptr;

		// inline delivery state (see dserver_kqchan_msgnum_mach_port_arm); guarded by _notificationMutex
		bool _armed = false; // the client has sent an arm message
		bool _awaitingRead = false; // no further events until the client reads the next one
		uint32_t _lastArming = 0; // the client's `armed` value when we last processed the knote inline
		bool _detached = false;
		bool _detachReplyPending = false;
		uint32_t _memoryOperations = 0; // microthreads that may access the client's memory for this channel
		uint64_t _sharedState = 0;
		uint64_t _defaultBuffer = 0;
		uint64_t _defaultBufferSize = 0;
		uint32_t _sequence = 0;

		void _modify(uint64_t receiveBuffer, uint64_t receiveBufferSize, uint64_t savedFilterFlags, pid_t nstid);
		void _read(uint64_t defaultBuffer, uint64_t defaultBufferSize, pid_t nstid, bool stackData);
		void _arm(uint64_t sharedState, uint64_t defaultBuffer, uint64_t defaultBufferSize, pid_t nstid);
		void _detach();

		void _notify();
		void _processInline();
		void _finishMemoryOperation(bool reopen, bool awaitRead);

		virtual void _processMessages();

		/**
		 * This method is used to check for events in an async, lock-safe manner.
		 * This is because the caller may be holding a lock on the kqchan or may even be outside a microthread,
		 * so the actual check needs to be scheduled in a kernel microthread.
		 */
		void _checkForEventsAsync();
		std::function<void()> _checkForEventsAsyncFactory();

	protected:
		virtual uintptr_t _idForProcess() const;

		virtual std::shared_ptr<Kqchan> sharedFromRoot();

	public:
		MachPort(std::shared_ptr<DarlingServer::Process> process, uint32_t port, uint64_t receiveBuffer, uint64_t receiveBufferSize, uint64_t savedFilterFlags);
		~MachPort();

		MachPort(const MachPort&) = delete;
		MachPort& operator=(const MachPort&) = delete;

		MachPort(MachPort&&) = delete;
		MachPort& operator=(MachPort&&) = delete;

		virtual int setup();
	};

	class Kqchan::Process: public Kqchan, public std::enable_shared_from_this<Process> {
		friend class DarlingServer::Process;

	private:
		// some events can be coalesced, but ones like NOTE_FORK and NOTE_EXIT can't be sent in a single event
		struct Event {
		public:
			uint32_t events;
			int64_t data;
			std::shared_ptr<Process> newKqchan;
		};

		pid_t _nspid;
		uint32_t _flags;
		std::mutex _mutex;
		std::deque<Event> _events;
		std::weak_ptr<DarlingServer::Process> _targetProcess;
		bool _attached = false;
		bool _ready = false; // its socket is set up: events can be announced

		void _modify(uint32_t flags);
		void _read();

		void _notify(uint32_t event, int64_t data);

		virtual void _processMessages();

		/**
		 * See Kqchan::MachPort::_checkForEventsAsync(); this does the same thing for process kqchannels.
		 */
		void _checkForEventsAsync();
		std::function<void()> _checkForEventsAsyncFactory();

	protected:
		virtual uintptr_t _idForProcess() const;

		virtual std::shared_ptr<Kqchan> sharedFromRoot();

	public:
		Process(std::shared_ptr<DarlingServer::Process> process, pid_t nspid, uint32_t flags);
		~Process();

		Process(const Process&) = delete;
		Process& operator=(const Process&) = delete;

		Process(Process&&) = delete;
		Process& operator=(Process&&) = delete;

		virtual int setup();

		virtual void logToStream(Log::Stream& stream) const;
	};
};

#endif // _DARLINGSERVER_KQCHAN_HPP_
