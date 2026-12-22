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

#ifndef _DARLINGSERVER_HW_BREAKPOINTS_HPP_
#define _DARLINGSERVER_HW_BREAKPOINTS_HPP_

#include <array>
#include <cstddef>
#include <cstring>
#include <mutex>
#include <string>
#include <sys/types.h>
#include <linux/perf_event.h>

#include <darlingserver/duct-tape/types.h>

namespace DarlingServer {
	namespace HardwareBreakpoints {
		// Bits of perf_event_attr's flags word (the bit fields after read_format) that headers older than Linux 5.13
		// do not name.
		constexpr uint64_t perfRemoveOnExec = UINT64_C(1) << 36;
		constexpr uint64_t perfSigtrap = UINT64_C(1) << 37;

		constexpr size_t attrFlagsOffset = offsetof(struct perf_event_attr, read_format) + sizeof(uint64_t);

		inline uint64_t attrFlags(const struct perf_event_attr& attr) {
			uint64_t flags;
			memcpy(&flags, reinterpret_cast<const char*>(&attr) + attrFlagsOffset, sizeof(flags));
			return flags;
		};

		inline void setAttrFlags(struct perf_event_attr& attr, uint64_t flags) {
			memcpy(reinterpret_cast<char*>(&attr) + attrFlagsOffset, &flags, sizeof(flags));
		};

		/**
		 * Fills a perf hardware breakpoint event that does what the given debug register slot does: it fires on the
		 * slot's condition in user mode and sends the thread a synchronous SIGTRAP (si_code TRAP_PERF) whose si_addr is
		 * the event's address. Returns false for a slot that has no such event.
		 */
		bool describe(const dtape_hw_breakpoint_t& slot, struct perf_event_attr& attr);

		/**
		 * Opens the event for one slot on the thread with the given Linux thread ID. Returns the event's file
		 * descriptor, or a negative errno.
		 */
		int open(pid_t tid, const dtape_hw_breakpoint_t& slot);

		/**
		 * Explains a failure of open(), naming what the host has to allow.
		 */
		std::string explainFailure(int error);

		/**
		 * The breakpoints armed on one thread: a perf event per enabled slot.
		 */
		class ThreadBreakpoints {
		private:
			std::mutex _lock;
			std::array<dtape_hw_breakpoint_t, DTAPE_HW_BREAKPOINT_COUNT> _slots {};
			std::array<int, DTAPE_HW_BREAKPOINT_COUNT> _fds;

		public:
			ThreadBreakpoints() {
				_fds.fill(-1);
			};
			~ThreadBreakpoints();
			ThreadBreakpoints(const ThreadBreakpoints&) = delete;
			ThreadBreakpoints& operator=(const ThreadBreakpoints&) = delete;

			/**
			 * Arms the given slots on the thread, keeping the events of slots that did not change. Either all of them
			 * are armed, or (on failure) the previous ones stay; only when the debug registers run out (a slot changes
			 * while all are in use) are the changed slots' old events closed first, and put back on failure as far as
			 * the host allows. Returns 0 or a negative errno.
			 */
			int set(pid_t tid, const dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT]);

			/**
			 * Drops every event, as an exec does.
			 */
			void clear();
		};
	};
};

#endif // _DARLINGSERVER_HW_BREAKPOINTS_HPP_
