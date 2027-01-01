/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _DARLINGSERVER_SERVER_HPP_
#define _DARLINGSERVER_SERVER_HPP_

#include <string>
#include <sys/epoll.h>
#include <thread>
#include <atomic>

#include <darlingserver/message.hpp>
#include <darlingserver/workers.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/monitor.hpp>

namespace DarlingServer {
	// throws when a socket at this path cannot be bound, because it does not fit in sockaddr_un::sun_path
	void checkSocketPathLength(const std::string& path);

	// NOTE: server instances MUST be created with `new` rather than as a normal local/stack variable
	class Server {
		friend class Monitor;

	private:
		int _listenerSocket;
		std::string _prefix;
		std::string _socketPath;
		// The clients' watch on the server's life: a FIFO nothing is ever written to, which the server holds open.
		// A client asks for a SIGKILL from its end, and the kernel sends it when the server's end closes.
		std::string _alivePath;
		int _aliveFD;
		int _epollFD;
		MessageQueue _inbox;
		MessageQueue _outbox;
		WorkQueue<std::shared_ptr<Thread>> _workQueue;
		bool _canRead = false;
		bool _canWrite = true;
		int _wakeupFD;
		bool _wakeupArmed = true;
		// After a call, the main loop can look for more work without sleeping (epoll_wait with a zero timeout) for
		// up to _spinNs, as the next call of a busy client often comes within a few microseconds and sleeping and being
		// woken for it costs about as much as the call itself. It does so only while calls come close together: when
		// the moving average of the gaps between calls (_gapAverageNs) is below _spinNs. It stops looking
		// (_spinBackedOff) after several looks in a row found no call, and starts again once several calls in a row
		// came within _spinNs of each other. Default 20 us; DSERVER_SPIN_US in darlingserver's environment sets it
		// (0: always sleep).
		uint64_t _spinNs = 0;
		uint64_t _lastCallNs = 0;
		uint64_t _gapAverageNs = 0;
		bool _spinArmed = false;
		bool _spinBackedOff = false;
		unsigned int _spinMisses = 0;
		unsigned int _closeCalls = 0;

		void _noteCallForSpin(uint64_t arrivalNs);

		uint64_t _startNs = 0;
		// set by the SIGUSR1 handler (see `requestStateDump`), acted on by the main loop; the eventfd is written
		// from the handler, so it is kept where the handler can read it without a lock
		static inline std::atomic<bool> _stateDumpRequested{false};
		static inline std::atomic<int> _stateDumpWakeFD{-1};
		void _dumpState();
		int _timerFD;
		uint64_t _currentTimerDeadline = 0;
		std::mutex _timerLock;
		std::vector<std::shared_ptr<Monitor>> _monitors;
		std::vector<std::shared_ptr<Monitor>> _monitorsWaitingToDie;
		std::mutex _monitorsLock;

		pid_t _launchdPID = -1;

		void _worker(std::shared_ptr<Thread> thread);
		void _dropMonitorThatThrew(std::shared_ptr<Monitor> monitor, const char* what);

		friend struct ::DTapeHooks;

	public:
		Server(std::string prefix);
		~Server();

		Server(const Server&) = delete;
		Server& operator=(const Server&) = delete;
		Server(Server&&) = delete;
		Server& operator=(Server&&) = delete;

		void start();

		void setLaunchdPID(pid_t pid) { _launchdPID = pid; }
		pid_t launchdPID() const { return _launchdPID; }

		/**
		 * CLOCK_MONOTONIC in nanoseconds. Shared with Thread, which stamps a call's start time with it.
		 */
		static uint64_t monotonicNs();


		void monitorProcess(std::shared_ptr<Process> process);

		/**
		 * Ends the server when launchd's process (a child of the server) exits, as nothing in the container can
		 * run without it, and writes its wait status to `launcherPipe` for a launcher that is still waiting for
		 * the container to start.
		 */
		void monitorInitProcess(pid_t pid, int launcherPipe);

		std::string prefix() const;

		static Server& sharedInstance();

		void scheduleThread(std::shared_ptr<Thread> thread);
		void dispatchCall(std::shared_ptr<Thread> thread);
		void dispatchRingCall(std::shared_ptr<Thread> thread);

		void addMonitor(std::shared_ptr<Monitor> monitor);
		void removeMonitor(std::shared_ptr<Monitor> monitor);

		void sendMessage(Message&& message);

		/**
		 * Asks the main loop to log the state of every thread. Async-signal-safe: it stores an atomic and writes an eventfd.
		 */
		static void requestStateDump();

		/**
		 * Inbound messages dropped because `Call::callFromMessage` threw (main loop only; read it from there).
		 */
		static uint64_t unroutableDropCount();
	};
};

#endif // _DARLINGSERVER_SERVER_HPP_
