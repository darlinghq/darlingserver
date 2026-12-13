// A process with many Mach ports (tests/debug-list-ports.sh): N receive rights, its pid in a file, then a wait.
//   manyports [count, default 5000] [pid file, default /tmp/manyports.pid] [seconds, default 120]
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char** argv) {
	int n = argc > 1 ? atoi(argv[1]) : 5000, made = 0;
	for (int i = 0; i < n; i++) {
		mach_port_t port;
		if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) == KERN_SUCCESS)
			made++;
	}
	FILE* f = fopen(argc > 2 ? argv[2] : "/tmp/manyports.pid", "w");
	if (f) {
		fprintf(f, "%d %d\n", getpid(), made);
		fclose(f);
	}
	sleep(argc > 3 ? atoi(argv[3]) : 120);
	return 0;
}
