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

// The perf events that stand for the x86 debug registers (src/hw-breakpoints.cpp): the event each kind of slot
// becomes, and, where the host allows perf hardware breakpoint events, that an armed slot sends this thread a
// SIGTRAP with si_code TRAP_PERF and the event's address, that re-arming an unchanged slot keeps its event, that a
// cleared slot no longer fires, and that a slot can move while all four are in use. Where the host does not give
// this user such events (kernel.perf_event_paranoid, a container's seccomp filter, no debug registers) the live
// checks are skipped.
#include <darlingserver/hw-breakpoints.hpp>

#include <csignal>
#include <cstdint>
#include <cstdio>
#include <linux/hw_breakpoint.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, ...) do { if (!(cond)) { std::printf("FAIL: " __VA_ARGS__); std::printf("\n"); failures++; } } while (0)

static dtape_hw_breakpoint_t slot(dtape_hw_breakpoint_condition_t condition, uint8_t length, uint64_t address) {
	dtape_hw_breakpoint_t s {};
	s.enabled = true;
	s.condition = condition;
	s.length = length;
	s.address = address;
	return s;
}

static bool userSigtrapEvent(const struct perf_event_attr& attr) {
	using namespace DarlingServer::HardwareBreakpoints;
#ifdef PERF_ATTR_SIZE_VER7
	// headers that name the fields also check the bit numbers
	if (!attr.sigtrap || !attr.remove_on_exec) {
		return false;
	}
#endif
	return (attrFlags(attr) & perfSigtrap) && (attrFlags(attr) & perfRemoveOnExec) && attr.exclude_kernel && attr.exclude_hv && attr.sample_period == 1;
}

static void test_describe() {
	struct perf_event_attr attr;

	dtape_hw_breakpoint_t off {};
	CHECK(!DarlingServer::HardwareBreakpoints::describe(off, attr), "a disabled slot has an event");

#if __aarch64__
	// arm64: a watchpoint is the run of bytes it names in one doubleword, at its exact address; a breakpoint is an
	// A64 instruction
	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_write, 4, 0x1004), attr), "write, 4 bytes");
	CHECK(attr.type == PERF_TYPE_BREAKPOINT && attr.bp_type == HW_BREAKPOINT_W && attr.bp_len == HW_BREAKPOINT_LEN_4 && attr.bp_addr == 0x1004,
		"write, 4 bytes: type %u bp_type %u len %llu addr %llx", attr.type, attr.bp_type, (unsigned long long) attr.bp_len, (unsigned long long) attr.bp_addr);
	CHECK(userSigtrapEvent(attr), "write: not a user-only synchronous SIGTRAP event");

	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_read, 3, 0x2001), attr), "read, 3 bytes");
	CHECK(attr.bp_type == HW_BREAKPOINT_R && attr.bp_len == HW_BREAKPOINT_LEN_3 && attr.bp_addr == 0x2001, "read, 3 bytes: bp_type %u len %llu addr %llx",
		attr.bp_type, (unsigned long long) attr.bp_len, (unsigned long long) attr.bp_addr);

	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_read_write, 8, 0x2000), attr) && attr.bp_type == HW_BREAKPOINT_RW && attr.bp_len == HW_BREAKPOINT_LEN_8,
		"read/write, 8 bytes: bp_type %u len %llu", attr.bp_type, (unsigned long long) attr.bp_len);

	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_execute, 4, 0x4004), attr), "execute");
	CHECK(attr.bp_type == HW_BREAKPOINT_X && attr.bp_len == HW_BREAKPOINT_LEN_4 && attr.bp_addr == 0x4004, "execute: bp_type %u len %llu addr %llx",
		attr.bp_type, (unsigned long long) attr.bp_len, (unsigned long long) attr.bp_addr);

	CHECK(!DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_write, 4, 0x1006), attr), "a run across two doublewords has an event");
	CHECK(!DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_write, 0, 0x1000), attr), "a length of 0 has an event");
#else
	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_write, 4, 0x1003), attr), "write, 4 bytes");
	CHECK(attr.type == PERF_TYPE_BREAKPOINT && attr.bp_type == HW_BREAKPOINT_W && attr.bp_len == HW_BREAKPOINT_LEN_4 && attr.bp_addr == 0x1000,
		"write, 4 bytes: type %u bp_type %u len %llu addr %llx", attr.type, attr.bp_type, (unsigned long long) attr.bp_len, (unsigned long long) attr.bp_addr);
	CHECK(userSigtrapEvent(attr), "write: not a user-only synchronous SIGTRAP event");

	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_read_write, 8, 0x2007), attr), "read/write, 8 bytes");
	CHECK(attr.bp_type == HW_BREAKPOINT_RW && attr.bp_len == HW_BREAKPOINT_LEN_8 && attr.bp_addr == 0x2000, "read/write, 8 bytes: bp_type %u len %llu addr %llx",
		attr.bp_type, (unsigned long long) attr.bp_len, (unsigned long long) attr.bp_addr);

	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_write, 1, 0x3003), attr) && attr.bp_len == HW_BREAKPOINT_LEN_1 && attr.bp_addr == 0x3003,
		"write, 1 byte: len %llu addr %llx", (unsigned long long) attr.bp_len, (unsigned long long) attr.bp_addr);
	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_write, 2, 0x3003), attr) && attr.bp_len == HW_BREAKPOINT_LEN_2 && attr.bp_addr == 0x3002,
		"write, 2 bytes: len %llu addr %llx", (unsigned long long) attr.bp_len, (unsigned long long) attr.bp_addr);

	CHECK(DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_execute, 1, 0x4005), attr), "execute");
	CHECK(attr.bp_type == HW_BREAKPOINT_X && attr.bp_len == sizeof(long) && attr.bp_addr == 0x4005, "execute: bp_type %u len %llu addr %llx",
		attr.bp_type, (unsigned long long) attr.bp_len, (unsigned long long) attr.bp_addr);

	CHECK(!DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_write, 3, 0x1000), attr), "a length of 3 has an event");
	CHECK(!DarlingServer::HardwareBreakpoints::describe(slot((dtape_hw_breakpoint_condition_t) 2, 4, 0x1000), attr), "an I/O breakpoint has an event");
	CHECK(!DarlingServer::HardwareBreakpoints::describe(slot(dtape_hw_breakpoint_read, 4, 0x1000), attr), "a load-only watchpoint has an event on x86");
#endif

	CHECK(DarlingServer::HardwareBreakpoints::explainFailure(EACCES).find("perf_event_paranoid") != std::string::npos,
		"EACCES is not explained by perf_event_paranoid");
	CHECK(DarlingServer::HardwareBreakpoints::explainFailure(EINVAL).find("Linux 5.13") != std::string::npos,
		"EINVAL does not name the kernel the events need");
}

static volatile uint64_t watched[4] __attribute__((aligned(32)));
static volatile int hits;
static volatile int last_code;
static void* volatile last_address;

static void on_trap(int, siginfo_t* info, void* context) {
	if (++hits > 32) {
		static const char message[] = "FAIL: the same access traps again and again\n";
		(void) !write(STDOUT_FILENO, message, sizeof(message) - 1);
		_exit(1);
	}
	last_code = info->si_code;
	last_address = info->si_addr;
#if __aarch64__
	// arm64 takes a watchpoint exception before the access, and the step the kernel would take over it is used up by
	// this handler's first instruction: returning to the same instruction traps again, so skip it
	static_cast<ucontext_t*>(context)->uc_mcontext.pc += 4;
#else
	(void) context;
#endif
}

static void test_live() {
	struct sigaction sa {};
	sa.sa_sigaction = on_trap;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGTRAP, &sa, nullptr);

	pid_t tid = syscall(SYS_gettid);
	dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT] {};
#if __aarch64__
	// the event's address is the slot's
	slots[2] = slot(dtape_hw_breakpoint_write, 4, (uintptr_t) &watched[1]);
#else
	// the event's address is the slot's rounded down to its length
	slots[2] = slot(dtape_hw_breakpoint_write, 4, (uintptr_t) &watched[1] + 1);
#endif

	DarlingServer::HardwareBreakpoints::ThreadBreakpoints breakpoints;
	int result = breakpoints.set(tid, slots);
	if (result < 0) {
		std::printf("SKIP live checks: %s\n", DarlingServer::HardwareBreakpoints::explainFailure(-result).c_str());
		return;
	}

	watched[1] = 1;
	CHECK(hits == 1, "a write to the watched word: %d SIGTRAPs, want 1", hits);
#if __aarch64__
	CHECK(watched[1] == 0, "the store happened although the handler skipped it");
#else
	CHECK(watched[1] == 1, "x86 reports a data watchpoint after the access, but the store is missing");
#endif
	CHECK(last_code == 6 /* TRAP_PERF */, "si_code %d, want TRAP_PERF", last_code);
	CHECK(last_address == (void*) &watched[1], "si_addr %p, want the event's address %p", last_address, (void*) &watched[1]);
	(void) watched[1];
	CHECK(hits == 1, "a read hit a write watchpoint");
	watched[0] = 1;
	CHECK(hits == 1, "a write next to the watched word hit");

	// arming the same slots again keeps the event, and another slot is added
	slots[0] = slot(dtape_hw_breakpoint_read_write, 8, (uintptr_t) &watched[3]);
	CHECK(breakpoints.set(tid, slots) == 0, "re-arming failed");
	watched[1] = 2;
	CHECK(hits == 2, "after re-arming, a write to the watched word: %d SIGTRAPs in all, want 2", hits);
	(void) watched[3];
	CHECK(hits == 3 && last_address == (void*) &watched[3], "a read of the read/write slot: %d SIGTRAPs, address %p", hits, last_address);

	// a cleared slot no longer fires
	slots[2] = {};
	CHECK(breakpoints.set(tid, slots) == 0, "clearing a slot failed");
	watched[1] = 3;
	CHECK(hits == 3, "a cleared slot fired");

#if !__aarch64__
	// with all four slots in use, one of them moves to another word (the CPU has no fifth debug register for the
	// new event while the old one is armed)
	for (int i = 0; i < DTAPE_HW_BREAKPOINT_COUNT; i++) {
		slots[i] = slot(dtape_hw_breakpoint_write, 1, (uintptr_t) &watched[i]);
	}
	CHECK(breakpoints.set(tid, slots) == 0, "arming four slots failed");
	slots[1] = slot(dtape_hw_breakpoint_write, 1, (uintptr_t) &watched[1] + 4);
	CHECK(breakpoints.set(tid, slots) == 0, "moving one of four slots failed");
	const int before = hits;
	((volatile uint8_t*) &watched[1])[0] = 1;
	CHECK(hits == before, "the moved slot still fired at its old address");
	((volatile uint8_t*) &watched[1])[4] = 1;
	watched[0] = 4;
	CHECK(hits == before + 2, "the moved slot and an unchanged one: %d SIGTRAPs, want 2", hits - before);
#endif

	const int armed = hits;
	breakpoints.clear();
	(void) watched[3];
	watched[0] = 5;
	CHECK(hits == armed, "a slot fired after clear()");
}

int main() {
	// the SIGTRAP cap leaves through _exit(), which drops what stdio still holds
	setvbuf(stdout, nullptr, _IOLBF, 0);
	test_describe();
	test_live();
	if (failures == 0) {
		std::printf("PASS hardware breakpoints\n");
	}
	return failures != 0;
}
