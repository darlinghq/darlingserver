// Copyright (C) 2026 Lubos Dolezel
// Guest test: the CPU time counters have no nice time, as on macOS, through host_statistics(), host_statistics64()
// and host_processor_info(), and the other states hold all the time. A child at the lowest priority keeps one CPU
// busy meanwhile.
//
//   clang cpu-load-ticks.c -o cpu-load-ticks
#include <mach/mach.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <unistd.h>

#define SECONDS 3

struct sample {
	uint32_t ticks[3][CPU_STATE_MAX]; // host_statistics, host_statistics64, the sum of host_processor_info
	natural_t cpus;
};

static int take(struct sample* s) {
	host_t host = mach_host_self();
	host_cpu_load_info_data_t load;
	mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
	if (host_statistics(host, HOST_CPU_LOAD_INFO, (host_info_t)&load, &count) != KERN_SUCCESS)
		return 0;
	for (int i = 0; i < CPU_STATE_MAX; i++)
		s->ticks[0][i] = load.cpu_ticks[i];

	count = HOST_CPU_LOAD_INFO_COUNT;
	if (host_statistics64(host, HOST_CPU_LOAD_INFO, (host_info64_t)&load, &count) != KERN_SUCCESS)
		return 0;
	for (int i = 0; i < CPU_STATE_MAX; i++)
		s->ticks[1][i] = load.cpu_ticks[i];

	processor_info_array_t info;
	mach_msg_type_number_t infoCount;
	if (host_processor_info(host, PROCESSOR_CPU_LOAD_INFO, &s->cpus, &info, &infoCount) != KERN_SUCCESS)
		return 0;
	processor_cpu_load_info_t each = (processor_cpu_load_info_t)info;
	for (int i = 0; i < CPU_STATE_MAX; i++) {
		s->ticks[2][i] = 0;
		for (natural_t cpu = 0; cpu < s->cpus; cpu++)
			s->ticks[2][i] += each[cpu].cpu_ticks[i];
	}
	vm_deallocate(mach_task_self(), (vm_address_t)info, infoCount * sizeof(integer_t));
	return 1;
}

int main(void) {
	static const char* const names[3] = { "host_statistics", "host_statistics64", "host_processor_info" };

	pid_t child = fork();
	if (child == 0) {
		setpriority(PRIO_PROCESS, 0, 20);
		alarm(SECONDS + 10);
		for (volatile unsigned long n = 0;; n++) {}
	}

	struct sample before, after;
	struct timeval start, end;
	gettimeofday(&start, NULL);
	int taken = take(&before);
	sleep(SECONDS);
	taken = take(&after) && taken;
	gettimeofday(&end, NULL);
	if (child > 0)
		kill(child, SIGKILL);
	if (child < 0 || !taken) {
		printf("FAIL: no child or no counters\n");
		return 1;
	}

	double seconds = end.tv_sec - start.tv_sec + (end.tv_usec - start.tv_usec) / 1e6;
	int fails = 0;
	for (int call = 0; call < 3; call++) {
		uint32_t delta[CPU_STATE_MAX], total = 0;
		for (int i = 0; i < CPU_STATE_MAX; i++)
			total += delta[i] = after.ticks[call][i] - before.ticks[call][i];
		// 100 ticks a second for each CPU; a fifth is allowed for the time the samples themselves take
		double expected = seconds * 100 * after.cpus;
		int ok = delta[CPU_STATE_USER] > 0 && before.ticks[call][CPU_STATE_NICE] == 0
			&& after.ticks[call][CPU_STATE_NICE] == 0 && total > expected * 0.8 && total < expected * 1.2;
		printf("%s %s: user %u system %u idle %u nice %u (total %u), %u ticks of nice time, %u ticks expected\n",
			ok ? "PASS" : "FAIL", names[call], delta[CPU_STATE_USER], delta[CPU_STATE_SYSTEM], delta[CPU_STATE_IDLE],
			delta[CPU_STATE_NICE], total, after.ticks[call][CPU_STATE_NICE], (unsigned)expected);
		fails += !ok;
	}
	return fails ? 1 : 0;
}
