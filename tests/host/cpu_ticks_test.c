// Copyright (C) 2026 Lubos Dolezel
//
// Runs parse_cpu_stat_line() of duct-tape/src/processor.c, cut out by tests/host/extract-static.sh into the file
// named by CPU_TICKS_INC, on "cpu" lines of /proc/stat: niced time is user time, CPU_STATE_NICE is 0 as in XNU,
// and the four states still add up to all of the line's time. Also runs the search for a CPU's line in a whole text,
// read from a pipe: Linux lists only the online CPUs, and an offline one keeps its last ticks.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// the values of <mach/machine.h>
#define CPU_STATE_USER 0
#define CPU_STATE_SYSTEM 1
#define CPU_STATE_IDLE 2
#define CPU_STATE_NICE 3

#include CPU_TICKS_INC

static int fails;
#define CHECK(c, what) do { int ok_ = (c); printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static bool parse(const char* line, uint32_t ticks[4]) {
	return parse_cpu_stat_line(line, line + strlen(line), ticks);
}

// runs cpu_load_ticks_from_stat() on `text`, which must fit in a pipe
static bool load(const char* text, int cpu, uint32_t* last, uint32_t ticks[4], bool* online) {
	int fds[2];
	if (pipe(fds) != 0 || write(fds[1], text, strlen(text)) != (ssize_t)strlen(text)) {
		perror("pipe");
		return false;
	}
	close(fds[1]);
	bool ok = cpu_load_ticks_from_stat(fds[0], cpu, last, ticks, online);
	close(fds[0]);
	return ok;
}

// whether CPU `cpu` is reported as online with `user` ticks of user time, or as offline with them
static bool reports(const char* text, int cpu, uint32_t* last, uint32_t user, bool expected_online) {
	uint32_t ticks[4] = {99, 99, 99, 99};
	bool online = !expected_online;
	return load(text, cpu, last, ticks, &online) && online == expected_online && ticks[CPU_STATE_USER] == user;
}

#define CPU(n, user) "cpu" #n " " #user " 0 1 2 0 0 0 0\n"
#define ALL "cpu  1000 0 1 2 0 0 0 0\n"

static void test_whole_text(void) {
	uint32_t ticks[4];
	uint32_t last[4] = {0};
	static const char ordinary[] = ALL CPU(0, 10) CPU(1, 11) CPU(2, 12) CPU(3, 13) "intr 5\n";

	CHECK(reports(ordinary, 0, last, 10, true) && reports(ordinary, 3, last, 13, true), "each CPU has its own line");
	CHECK(reports(ordinary, -1, NULL, 1000, true), "the sum of all CPUs is read");

	uint32_t front[4] = {0};
	CHECK(reports(ALL CPU(1, 11) CPU(2, 12), 0, front, 0, false), "a CPU offline at the front is not running and has no time");
	CHECK(reports(ALL CPU(1, 11) CPU(2, 12), 1, last, 11, true), "the CPU after a gap keeps its number");

	uint32_t middle[4] = {0};
	CHECK(reports(ordinary, 2, middle, 12, true), "a CPU is seen online");
	CHECK(reports(ALL CPU(0, 10) CPU(1, 11) CPU(3, 13), 2, middle, 12, false), "a CPU offline in the middle keeps its ticks");
	CHECK(reports(ALL CPU(0, 10) CPU(1, 11) CPU(3, 13), 3, last, 13, true), "the CPU after it is not shifted");

	uint32_t end[4] = {0};
	CHECK(reports(ALL CPU(0, 10) "intr 5\n", 1, end, 0, false), "a CPU offline at the end is not running");

	CHECK(reports(ALL CPU(0, 10), 0, last, 10, true), "a single CPU is read");
	CHECK(reports(ALL CPU(0, 10) CPU(1, 11) CPU(10, 20) CPU(100, 30), 10, last, 20, true), "lines of further CPUs are told apart");

	char text[12000] = "intr";
	for (size_t i = 4; i < 10000; i += 2) {
		memcpy(text + i, " 7", 2);
	}
	strcat(text, "\n" CPU(0, 10));
	CHECK(reports(text, 0, last, 10, true), "a line longer than the buffer is skipped");

	CHECK(!load(ALL "cpu0 1 2 3\n", 0, last, ticks, NULL), "a malformed line of the CPU fails");
	CHECK(reports(ALL "cpux 1\n" CPU(1, 11), 1, last, 11, true), "a malformed line of no CPU is skipped");
	CHECK(!load("intr 5\n", -1, NULL, ticks, NULL), "a text without the sum of all CPUs fails");
	CHECK(!cpu_load_ticks_from_stat(-1, 0, last, ticks, NULL), "a text that cannot be read fails");
}

int main(void) {
	uint32_t ticks[4];

	test_whole_text();

	CHECK(parse("  100 40 30 500 5 2 3 1", ticks), "a line of eight fields is read");
	CHECK(ticks[CPU_STATE_USER] == 140, "niced time is user time");
	CHECK(ticks[CPU_STATE_NICE] == 0, "there is no nice time");
	CHECK(ticks[CPU_STATE_SYSTEM] == 35, "system time includes the interrupt handlers");
	CHECK(ticks[CPU_STATE_IDLE] == 506, "idle time includes I/O wait and stolen time");
	CHECK(ticks[0] + ticks[1] + ticks[2] + ticks[3] == 681, "the states add up to all the time");

	CHECK(parse(" 7 11 13 17", ticks) && ticks[CPU_STATE_USER] == 18 && ticks[CPU_STATE_NICE] == 0, "an old kernel's four fields are read");
	CHECK(!parse(" 7 11 13", ticks), "three fields are not enough");

	return fails ? 1 : 0;
}
