// Copyright (C) 2027 Lubos Dolezel
// Guest test: the Mach calendar clock reads the time since the Epoch, as gettimeofday() does, and the server stays up.
//
//   clang calendar-clock.c -o calendar-clock
#include <mach/clock.h>
#include <mach/mach.h>
#include <stdio.h>
#include <sys/time.h>

static int failures;

static void check(int ok, const char* what) {
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	fflush(stdout);
	if (!ok)
		failures++;
}

static int near_now(unsigned int seconds) {
	struct timeval now;
	gettimeofday(&now, NULL);
	long difference = (long)now.tv_sec - (long)seconds;
	return difference >= -2 && difference <= 2;
}

int main(void) {
	clock_serv_t calendar = MACH_PORT_NULL, system_clock = MACH_PORT_NULL;
	mach_timespec_t first, second;

	check(host_get_clock_service(mach_host_self(), CALENDAR_CLOCK, &calendar) == KERN_SUCCESS, "calendar clock service");
	check(clock_get_time(calendar, &first) == KERN_SUCCESS, "clock_get_time");
	check(near_now(first.tv_sec), "the calendar clock agrees with gettimeofday()");
	check(first.tv_nsec >= 0 && first.tv_nsec < 1000000000, "nanoseconds in range");
	check(clock_get_time(calendar, &second) == KERN_SUCCESS
		&& (second.tv_sec > first.tv_sec || (second.tv_sec == first.tv_sec && second.tv_nsec >= first.tv_nsec)),
		"a second reading is not earlier");

	check(host_get_clock_service(mach_host_self(), SYSTEM_CLOCK, &system_clock) == KERN_SUCCESS, "system clock service");
	check(clock_get_time(system_clock, &first) == KERN_SUCCESS, "clock_get_time of the system clock");

	return failures != 0;
}
