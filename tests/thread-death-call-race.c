// Copyright (C) 2026 Darling contributors
//
// Kills processes whose threads are in the middle of server calls. darlingserver handles the death of a process on one
// host thread while its workers may be finishing calls of that process on others.
//
// Usage: thread-death-call-race [seconds] [threads per child]
// Prints "killed <n>" and exits 0; if darlingserver dies, so does this program, without that line.
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void* callServer(void* context) {
	(void)context;
	for (;;) {
		mach_port_name_array_t names;
		mach_port_type_array_t types;
		mach_msg_type_number_t nameCount, typeCount;
		if (mach_port_names(mach_task_self(), &names, &nameCount, &types, &typeCount) == KERN_SUCCESS) {
			vm_deallocate(mach_task_self(), (vm_address_t)names, nameCount * sizeof(*names));
			vm_deallocate(mach_task_self(), (vm_address_t)types, typeCount * sizeof(*types));
		}
	}
	return NULL;
}

int main(int argc, char** argv) {
	time_t end = time(NULL) + (argc > 1 ? atoi(argv[1]) : 20);
	int threads = argc > 2 ? atoi(argv[2]) : 8;
	unsigned long killed = 0;

	while (time(NULL) < end) {
		pid_t child = fork();
		if (child < 0) {
			perror("fork");
			return 1;
		}
		if (child == 0) {
			for (int i = 0; i < threads; ++i) {
				pthread_t thread;
				if (pthread_create(&thread, NULL, callServer, NULL) != 0)
					_exit(1);
			}
			pause();
			_exit(1);
		}
		usleep(5000 + arc4random_uniform(5000));
		kill(child, SIGKILL);
		if (waitpid(child, NULL, 0) != child) {
			perror("waitpid");
			return 1;
		}
		++killed;
	}
	printf("killed %lu\n", killed);
	return 0;
}
