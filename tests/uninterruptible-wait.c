// Copyright (C) 2026 Darling contributors
//
// Threads whose calls find the lock of their task taken and pause in the server, and that get signals meanwhile.
//
// Usage: uninterruptible-wait [seconds] [threads]
// Prints "signals <n>" and exits 0; if darlingserver dies, so does this program, without that line.
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static void *nothing(void *context) {
	return NULL;
}

// starting a thread holds the lock of the task
static void *startThreads(void *context) {
	for (;;) {
		pthread_t thread;
		if (pthread_create(&thread, NULL, nothing, NULL) == 0)
			pthread_join(thread, NULL);
	}
}

// a call that pauses when the lock is taken
static void *askAboutPort(void *context) {
	for (;;) {
		mach_port_urefs_t references;
		mach_port_get_refs(mach_task_self(), mach_task_self(), MACH_PORT_RIGHT_SEND, &references);
	}
}

static void handler(int signal) {
}

int main(int argc, char **argv) {
	time_t end = time(NULL) + (argc > 1 ? atoi(argv[1]) : 5);
	int count = argc > 2 ? atoi(argv[2]) : 16;
	struct sigaction action = {.sa_handler = handler, .sa_flags = SA_RESTART};
	unsigned long signals = 0;
	pthread_t threads[256];

	sigaction(SIGUSR1, &action, NULL);
	for (int i = 0; i < count; ++i)
		pthread_create(&threads[i], NULL, i % 2 ? askAboutPort : startThreads, NULL);
	for (; time(NULL) < end; ++signals)
		pthread_kill(threads[arc4random_uniform(count)], SIGUSR1);
	printf("signals %lu\n", signals);
	return 0;
}
