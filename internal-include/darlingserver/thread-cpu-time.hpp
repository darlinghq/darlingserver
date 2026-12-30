/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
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

#ifndef _DARLINGSERVER_THREAD_CPU_TIME_HPP_
#define _DARLINGSERVER_THREAD_CPU_TIME_HPP_

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <string>

#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

namespace DarlingServer {
	/**
	 * Reads how long a thread of another process has run, for callers that ask often.
	 *
	 * Linux only lets a process use the CPU clocks of its own threads, so the time comes from the thread's `schedstat`
	 * in /proc. The file stays open after the first use; most of the cost is in opening it. An open file belongs to that
	 * one thread: once the thread is gone, reading fails, even if its ID is in use again.
	 */
	class ThreadCpuTime {
	private:
		std::mutex _mutex;
		int _fd = -1;

	public:
		ThreadCpuTime() = default;
		ThreadCpuTime(const ThreadCpuTime&) = delete;
		ThreadCpuTime& operator=(const ThreadCpuTime&) = delete;

		~ThreadCpuTime() {
			if (_fd >= 0) {
				close(_fd);
			}
		};

		/**
		 * @returns The thread's CPU time in nanoseconds, or 0 if it can't be read this way: the thread is gone, or the
		 *          kernel doesn't keep these times.
		 */
		uint64_t read(pid_t pid, pid_t tid) {
			std::scoped_lock lock(_mutex);

			if (_fd < 0) {
				_fd = open(("/proc/" + std::to_string(pid) + "/task/" + std::to_string(tid) + "/schedstat").c_str(), O_RDONLY | O_CLOEXEC);
				if (_fd < 0) {
					return 0;
				}
			}

			// three numbers; the first one is the time spent on the CPU
			char text[96];
			ssize_t length;
			do {
				length = pread(_fd, text, sizeof(text) - 1, 0);
			} while (length < 0 && errno == EINTR);
			if (length <= 0) {
				return 0;
			}
			text[length] = '\0';
			return std::strtoull(text, nullptr, 10);
		};
	};
};

#endif // _DARLINGSERVER_THREAD_CPU_TIME_HPP_
