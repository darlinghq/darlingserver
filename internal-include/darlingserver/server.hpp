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

#include <darlingserver/message.hpp>
#include <darlingserver/workers.hpp>
#include <darlingserver/call.hpp>
#include <darlingserver/registry.hpp>
#include <darlingserver/utility.hpp>
#include <darlingserver/monitor.hpp>

namespace DarlingServer {
	namespace ContainerEnrollment { class FirstCheckin; class BootstrapChild; }

	// NOTE: server instances MUST be created with `new` rather than as a normal local/stack variable
	class Server {
		friend class Monitor;

	private:
		int _listenerSocket;
		std::string _prefix;
		FD _privateSocketDirectory;
		std::string _socketPath;
		std::unique_ptr<ContainerEnrollment::FirstCheckin> _startupCheckin;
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
		int _timerFD;
		uint64_t _currentTimerDeadline = 0;
		std::mutex _timerLock;
		std::vector<std::shared_ptr<Monitor>> _monitors;
		std::vector<std::shared_ptr<Monitor>> _monitorsWaitingToDie;
		std::mutex _monitorsLock;

		void _worker(std::shared_ptr<Thread> thread);
		void _dropMonitorThatThrew(std::shared_ptr<Monitor> monitor, const char* what);

		friend struct ::DTapeHooks;

	public:
		Server(std::string prefix);
		Server(std::string prefix, std::unique_ptr<ContainerEnrollment::FirstCheckin> startupCheckin,
			FD privateSocketDirectory);
		bool releaseStartupChild(ContainerEnrollment::BootstrapChild& child, std::string& error);
		bool acceptsStartupMessage(Message& message) const;
		bool acceptsStartupProcess(const Process& process) const;
		bool bindStartupCheckin(Process& process);
		int lookupStartupContainerData(const Process& process, uintptr_t identifier, uint32_t length, uint32_t& guestUid) const;
		~Server();

		Server(const Server&) = delete;
		Server& operator=(const Server&) = delete;
		Server(Server&&) = delete;
		Server& operator=(Server&&) = delete;

		void start();

		void monitorProcess(std::shared_ptr<Process> process);

		std::string prefix() const;

		static Server& sharedInstance();

		void scheduleThread(std::shared_ptr<Thread> thread);
		void dispatchCall(std::shared_ptr<Thread> thread);
		void dispatchRingCall(std::shared_ptr<Thread> thread);

		void addMonitor(std::shared_ptr<Monitor> monitor);
		void removeMonitor(std::shared_ptr<Monitor> monitor);

		void sendMessage(Message&& message);
	};
};

#endif // _DARLINGSERVER_SERVER_HPP_
