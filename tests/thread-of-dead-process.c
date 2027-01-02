// Copyright (C) 2026 Darling contributors
//
// Sends darlingserver calls of threads it does not know, right after the last thread it knew of their process has
// checked out. A worker retires the process then, while the server's main loop looks up or registers it for the next
// call. Calls that a dying process left in the server's socket arrive like that.
//
// Usage: thread-of-dead-process [seconds]
// Prints "processes <n>" and exits 0; if darlingserver dies, so does this program, without that line.
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <darlingserver/rpc.h>

// dserver_rpc_call_checkout_t, for a checkout without an exec
struct checkout {
	uint32_t number;
	int32_t pid;
	int32_t tid;
	uint32_t architecture;
	int32_t execListenerPipe;
	uint8_t executingMacho;
};

static void child(void) {
	struct sockaddr_un server = { .sun_family = AF_UNIX, .sun_path = "/.darlingserver.sock" };
	int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0 || connect(fd, (struct sockaddr*)&server, sizeof(server)) != 0) {
		perror("connect to darlingserver");
		_exit(1);
	}
	struct checkout call = { .number = dserver_callnum_checkout, .pid = getpid(), .tid = getpid(),
		.architecture = sizeof(void*) == 8 ? 2 : 1, .execListenerPipe = -1 };
	for (int i = 0; i < 200; ++i) {
		if (send(fd, &call, sizeof(call), 0) != sizeof(call)) {
			perror("send");
			_exit(1);
		}
		call.tid = 0x10000000 + i;
	}
	kill(getpid(), SIGKILL);
}

int main(int argc, char** argv) {
	time_t end = time(NULL) + (argc > 1 ? atoi(argv[1]) : 20);
	unsigned long processes = 0;

	while (time(NULL) < end) {
		int status;
		pid_t pid = fork();
		if (pid < 0) {
			perror("fork");
			return 1;
		}
		if (pid == 0)
			child();
		if (waitpid(pid, &status, 0) != pid || !WIFSIGNALED(status)) {
			fprintf(stderr, "a child could not send its calls\n");
			return 1;
		}
		++processes;
	}
	printf("processes %lu\n", processes);
	return 0;
}
