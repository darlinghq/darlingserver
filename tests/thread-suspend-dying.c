// Copyright (C) 2026 Lubos Dolezel
// thread_suspend() of a thread that is exiting (tests/thread-suspend-dying.sh): the suspender never waits for ever, and a
// thread that had already ended answers KERN_TERMINATED, as on XNU, instead of KERN_SUCCESS. Creates many short-lived threads,
// suspends each as soon as it has published its Mach port, resumes the ones that were suspended and joins them. Prints one line:
//   iterations <n> success <n> terminated <n> other <n>
// and exits 0 when it got there.
#include <mach/mach.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

static mach_port_t port;
static int ready;

static void *worker(void *arg)
{
	port = mach_thread_self();
	__atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
	for (volatile long i = 0; i < (long)arg; i++)
		;
	return NULL;
}

int main(int argc, char **argv)
{
	int iterations = argc > 1 ? atoi(argv[1]) : 3000, success = 0, terminated = 0, other = 0;

	for (int i = 0; i < iterations; i++) {
		pthread_t thread;
		ready = 0;
		pthread_create(&thread, NULL, worker, (void *)(long)(i % 50));
		while (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE))
			;
		kern_return_t kr = thread_suspend(port);
		if (kr == KERN_SUCCESS) {
			success++;
			thread_resume(port);
		} else if (kr == KERN_TERMINATED) {
			terminated++;
		} else {
			other++;
		}
		pthread_join(thread, NULL);
		mach_port_deallocate(mach_task_self(), port);
	}
	printf("iterations %d success %d terminated %d other %d\n", iterations, success, terminated, other);
	return 0;
}
