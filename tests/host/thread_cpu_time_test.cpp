// Copyright (C) 2026 Lubos Dolezel
// The CPU time of a thread of another process: finer than a clock tick, growing only while the thread runs, and gone with
// the thread.
#include <darlingserver/thread-cpu-time.hpp>

#include <cstdio>
#include <csignal>
#include <ctime>
#include <sys/wait.h>

static int failures = 0;
static void check(bool ok, const char* what) {
	printf("%s: %s\n", ok ? "ok" : "FAIL", what);
	failures += !ok;
}

static uint64_t ownTime() {
	timespec now;
	clock_gettime(CLOCK_THREAD_CPUTIME_ID, &now);
	return now.tv_sec * 1000000000ull + now.tv_nsec;
}

int main() {
	int go[2], done[2];
	if (pipe(go) != 0 || pipe(done) != 0) {
		return 1;
	}
	const pid_t child = fork();
	if (child == 0) {
		close(go[1]);
		char byte;
		// works for 3 ms, less than a clock tick, each time it is told to
		while (read(go[0], &byte, 1) == 1) {
			const uint64_t end = ownTime() + 3000000;
			while (ownTime() < end) {}
			if (write(done[1], &byte, 1) != 1) {
				break;
			}
			// its time is only final once it sleeps in read()
		}
		_exit(0);
	}
	close(go[0]);

	const auto settled = [child](DarlingServer::ThreadCpuTime& time) {
		uint64_t before, after = time.read(child, child);
		do {
			before = after;
			usleep(20000);
			after = time.read(child, child);
		} while (after != before);
		return after;
	};

	DarlingServer::ThreadCpuTime time;
	const uint64_t start = settled(time);
	if (start == 0) {
		printf("skipped: this kernel keeps no schedstat times\n");
		kill(child, SIGKILL);
		waitpid(child, nullptr, 0);
		return 77;
	}
	uint64_t last = start;
	for (int i = 0; i < 3; ++i) {
		char byte = 0;
		check(write(go[1], &byte, 1) == 1 && read(done[0], &byte, 1) == 1, "the other process worked");
		const uint64_t now = settled(time);
		check(now - last >= 3000000 && now - last < 1000000000, "its thread's time grew by the time it worked");
		last = now;
	}
	check(DarlingServer::ThreadCpuTime().read(child, child) == last, "a file opened later says the same");

	kill(child, SIGKILL);
	waitpid(child, nullptr, 0);
	check(time.read(child, child) == 0, "no time once the thread is gone");
	check(DarlingServer::ThreadCpuTime().read(child, child) == 0, "and none for a thread that was gone before");
	return failures != 0;
}
