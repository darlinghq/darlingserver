// Copyright (C) 2026 Lubos Dolezel
//
// Runs parse_cpu_stat_line() of duct-tape/src/processor.c, cut out by tests/host/extract-static.sh into the file
// named by CPU_TICKS_INC, on "cpu" lines of /proc/stat: niced time is user time, CPU_STATE_NICE is 0 as in XNU,
// and the four states still add up to all of the line's time.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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

int main(void) {
	uint32_t ticks[4];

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
