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

#include <darlingserver/hw-breakpoints.hpp>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <linux/hw_breakpoint.h>
#include <sys/syscall.h>
#include <unistd.h>

// A program does not see the x86 or arm64 debug registers on Linux; a perf hardware breakpoint event per slot programs
// one for it. The kernel arms it while the thread runs in user mode and reports a hit with a SIGTRAP to that thread,
// whose si_code is TRAP_PERF and whose si_addr is the event's address (on x86 the slot's address rounded down to its
// length, as the event needs it to be aligned; on arm64 the slot's address).

bool DarlingServer::HardwareBreakpoints::describe(const dtape_hw_breakpoint_t& slot, struct perf_event_attr& attr) {
	memset(&attr, 0, sizeof(attr));
	if (!slot.enabled) {
		return false;
	}

	attr.type = PERF_TYPE_BREAKPOINT;
	attr.size = sizeof(attr);
	attr.sample_period = 1;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	// a synchronous SIGTRAP in the thread, as the debug exception gives; the kernel only allows that together with
	// removing the event on exec, which also drops it where XNU's new image starts without debug state
	setAttrFlags(attr, attrFlags(attr) | perfSigtrap | perfRemoveOnExec);

	switch (slot.condition) {
		case dtape_hw_breakpoint_execute:
			attr.bp_type = HW_BREAKPOINT_X;
#if __aarch64__
			// an A64 instruction
			attr.bp_len = HW_BREAKPOINT_LEN_4;
#else
			// the kernel wants the size of a long for an instruction breakpoint
			attr.bp_len = sizeof(long);
#endif
			attr.bp_addr = slot.address;
			return true;
		case dtape_hw_breakpoint_write:
			attr.bp_type = HW_BREAKPOINT_W;
			break;
		case dtape_hw_breakpoint_read_write:
			attr.bp_type = HW_BREAKPOINT_RW;
			break;
#if __aarch64__
		case dtape_hw_breakpoint_read:
			attr.bp_type = HW_BREAKPOINT_R;
			break;
#endif
		default:
			return false;
	}

#if __aarch64__
	// an arm64 watchpoint covers any run of 1 to 8 bytes of one doubleword (DBGWCR's byte address select), which the
	// kernel builds from the exact address and the length (HW_BREAKPOINT_LEN_n is n)
	if (slot.length < 1 || slot.length > 8 || (slot.address & 7) + slot.length > 8) {
		return false;
	}
	attr.bp_len = slot.length;
	attr.bp_addr = slot.address;
	return true;
#endif

	switch (slot.length) {
		case 1: attr.bp_len = HW_BREAKPOINT_LEN_1; break;
		case 2: attr.bp_len = HW_BREAKPOINT_LEN_2; break;
		case 4: attr.bp_len = HW_BREAKPOINT_LEN_4; break;
		case 8: attr.bp_len = HW_BREAKPOINT_LEN_8; break;
		default: return false;
	}
	attr.bp_addr = slot.address & ~(uint64_t)(slot.length - 1);
	return true;
};

int DarlingServer::HardwareBreakpoints::open(pid_t tid, const dtape_hw_breakpoint_t& slot) {
	struct perf_event_attr attr;
	if (!describe(slot, attr)) {
		return -EINVAL;
	}
	int fd = syscall(SYS_perf_event_open, &attr, tid, -1, -1, PERF_FLAG_FD_CLOEXEC);
	if (fd < 0) {
		return -errno;
	}
	return fd;
};

std::string DarlingServer::HardwareBreakpoints::explainFailure(int error) {
	std::string text = "perf_event_open() failed: ";
	text += strerror(error);
	if (error == EACCES || error == EPERM) {
		std::ifstream paranoidFile("/proc/sys/kernel/perf_event_paranoid");
		int paranoid = 0;
		if (!(paranoidFile >> paranoid)) {
			text += "; the host does not let this user open perf events";
		} else if (paranoid > 2) {
			text += "; kernel.perf_event_paranoid is " + std::to_string(paranoid) + ", and hardware breakpoints need 2 or lower";
		} else {
			text += "; kernel.perf_event_paranoid allows them (" + std::to_string(paranoid) + "), so a security policy (seccomp, LSM) denies perf events to darlingserver";
		}
	} else if (error == ENOSPC) {
		text += "; the CPU's debug registers are in use (by a debugger or perf on the host)";
	} else if (error == ENOENT || error == EOPNOTSUPP || error == ENODEV || error == ENOSYS) {
		text += "; the host kernel has no hardware breakpoint events";
	} else if (error == EINVAL) {
		text += "; a kernel older than Linux 5.13 refuses the event this way, as it cannot send a SIGTRAP from it";
	}
	return text;
};

DarlingServer::HardwareBreakpoints::ThreadBreakpoints::~ThreadBreakpoints() {
	clear();
};

static bool sameSlot(const dtape_hw_breakpoint_t& a, const dtape_hw_breakpoint_t& b) {
	if (a.enabled != b.enabled) {
		return false;
	}
	if (!a.enabled) {
		return true;
	}
	return a.condition == b.condition && a.length == b.length && a.address == b.address;
};

// opens the events of the slots in `slots` that differ from what `_slots` holds; false (with the error) if one cannot
// be opened, and then none is left open
static bool openChanged(pid_t tid, const dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT], const std::array<dtape_hw_breakpoint_t, DTAPE_HW_BREAKPOINT_COUNT>& current, std::array<int, DTAPE_HW_BREAKPOINT_COUNT>& opened, int& error) {
	opened.fill(-1);
	for (size_t i = 0; i < DTAPE_HW_BREAKPOINT_COUNT; ++i) {
		if (!slots[i].enabled || sameSlot(slots[i], current[i])) {
			continue;
		}
		int fd = DarlingServer::HardwareBreakpoints::open(tid, slots[i]);
		if (fd < 0) {
			for (int& other: opened) {
				if (other >= 0) {
					close(other);
				}
				other = -1;
			}
			error = fd;
			return false;
		}
		opened[i] = fd;
	}
	return true;
};

int DarlingServer::HardwareBreakpoints::ThreadBreakpoints::set(pid_t tid, const dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT]) {
	std::unique_lock lock(_lock);
	std::array<int, DTAPE_HW_BREAKPOINT_COUNT> opened;
	int error = 0;

	// the new events are opened while the old ones are still armed, so that a failure leaves the thread as it was
	if (!openChanged(tid, slots, _slots, opened, error)) {
		if (error != -ENOSPC) {
			return error;
		}

		// the CPU's debug registers are all in use (on x86 it has as many as there are slots): a slot that changes from
		// one breakpoint to another while the others are in use needs its old event closed first
		std::array<dtape_hw_breakpoint_t, DTAPE_HW_BREAKPOINT_COUNT> old = _slots;
		for (size_t i = 0; i < DTAPE_HW_BREAKPOINT_COUNT; ++i) {
			if (!sameSlot(slots[i], _slots[i]) && _fds[i] >= 0) {
				close(_fds[i]);
				_fds[i] = -1;
				_slots[i] = {};
			}
		}
		if (!openChanged(tid, slots, _slots, opened, error)) {
			// put back what was there, as far as it goes
			std::array<int, DTAPE_HW_BREAKPOINT_COUNT> restored;
			int restoreError = 0;
			std::array<dtape_hw_breakpoint_t, DTAPE_HW_BREAKPOINT_COUNT> wanted = old;
			if (openChanged(tid, wanted.data(), _slots, restored, restoreError)) {
				for (size_t i = 0; i < DTAPE_HW_BREAKPOINT_COUNT; ++i) {
					if (restored[i] >= 0) {
						_fds[i] = restored[i];
						_slots[i] = old[i];
					}
				}
			}
			return error;
		}
	}

	for (size_t i = 0; i < DTAPE_HW_BREAKPOINT_COUNT; ++i) {
		if (sameSlot(slots[i], _slots[i])) {
			continue;
		}
		if (_fds[i] >= 0) {
			close(_fds[i]);
		}
		_fds[i] = opened[i];
		_slots[i] = slots[i];
	}
	return 0;
};

void DarlingServer::HardwareBreakpoints::ThreadBreakpoints::clear() {
	std::unique_lock lock(_lock);
	for (size_t i = 0; i < DTAPE_HW_BREAKPOINT_COUNT; ++i) {
		if (_fds[i] >= 0) {
			close(_fds[i]);
		}
		_fds[i] = -1;
		_slots[i] = {};
	}
};
