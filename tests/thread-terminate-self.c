// Copyright (C) 2026 Logan Shire
// thread_terminate from a process (tests/thread-terminate-self.sh): one thread ends itself, then the main thread asks
// to end another thread of the process. Prints one line, then exits:
//   self-returned <0 or 1> other <kern_return_t>
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

static volatile int selfReturned;

static void* endsItself(void* unused) {
	(void)unused;
	thread_terminate(mach_thread_self()); // never returns
	selfReturned = 1;
	return NULL;
}

static void* sleeps(void* unused) {
	(void)unused;
	for (;;)
		pause();
	return NULL;
}

int main(void) {
	pthread_t a, b;
	pthread_create(&a, NULL, endsItself, NULL);
	pthread_create(&b, NULL, sleeps, NULL);
	sleep(1);

	kern_return_t other = thread_terminate(pthread_mach_thread_np(b));
	sleep(1);

	printf("self-returned %d other %d\n", selfReturned, other);
	fflush(stdout);
	_exit(0);
}
