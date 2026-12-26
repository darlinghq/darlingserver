// Copyright (C) 2026 Lubos Dolezel
//
// Asks for the regions of child processes while they are killed: threads call mach_vm_region on a child's task
// port over and over (four threads at once), and the main thread kills the child after a short, varying delay. A call that holds the child's
// map while its process dies must not leave the server with a map destroyed under it.
// Prints "map-ref-dead-task rounds <n> answered <calls that succeeded> refused <calls that failed>".

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static mach_port_t child_task;
static atomic_int stop;
static atomic_ulong answered, refused;

static void* query(void* unused)
{
	(void)unused;
	while (!atomic_load(&stop)) {
		mach_vm_address_t address = 0;
		mach_vm_size_t size = 0;
		vm_region_basic_info_data_64_t info;
		mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
		mach_port_t object = MACH_PORT_NULL;
		kern_return_t kr = mach_vm_region(child_task, &address, &size, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
		if (kr == KERN_SUCCESS) {
			++answered;
		} else {
			++refused;
		}
	}
	return NULL;
}

int main(int argc, char** argv)
{
	int rounds = argc > 1 ? atoi(argv[1]) : 100;
	for (int round = 0; round < rounds; ++round) {
		pid_t child = fork();
		if (child < 0) {
			perror("fork");
			return 2;
		}
		if (child == 0) {
			for (;;) {
				pause();
			}
		}
		if (task_for_pid(mach_task_self(), child, &child_task) != KERN_SUCCESS) {
			fprintf(stderr, "task_for_pid failed\n");
			kill(child, SIGKILL);
			waitpid(child, NULL, 0);
			return 3;
		}
		atomic_store(&stop, 0);
		pthread_t threads[4];
		for (int i = 0; i < 4; ++i) {
			pthread_create(&threads[i], NULL, query, NULL);
		}
		usleep((round % 20) * 100);
		kill(child, SIGKILL);
		waitpid(child, NULL, 0);
		// a few more calls on the dead task's port
		usleep(2000);
		atomic_store(&stop, 1);
		for (int i = 0; i < 4; ++i) {
			pthread_join(threads[i], NULL);
		}
		mach_port_deallocate(mach_task_self(), child_task);
	}
	printf("map-ref-dead-task rounds %d answered %lu refused %lu\n", rounds, answered, refused);
	return 0;
}
