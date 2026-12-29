// Copyright (C) 2026 Lubos Dolezel
// task_suspend() stops every thread of the task, also one that is being created at that moment
// (tests/thread-create-suspended-task.sh). A child process starts one short-lived thread after the other; each counts in
// shared memory while it runs. The parent suspends the child's task at varying moments, checks that no counter moves until
// it resumes the task, and that they move again afterwards. The parent gets the child's task port in a message from the
// child, whose bootstrap port is replaced for that, so no privilege is needed. Prints
//   rounds <n> ran while suspended <n> did not go on <n>
// and exits 0 if the last two are 0.
#include <mach/mach.h>
#include <mach/mach_error.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
	mach_msg_header_t head;
	mach_msg_body_t body;
	mach_msg_port_descriptor_t task;
	mach_msg_trailer_t trailer;
} port_message_t;

static volatile unsigned long *steps;

static void check(const char *what, kern_return_t kr)
{
	if (kr != KERN_SUCCESS) {
		printf("FAIL: %s: %s\n", what, mach_error_string(kr));
		exit(2);
	}
}

static void *count(void *arg)
{
	(void)arg;
	for (int i = 0; i < 20000; i++)
		__atomic_add_fetch(steps, 1, __ATOMIC_RELAXED);
	return NULL;
}

static void child(void)
{
	mach_port_t parent;
	port_message_t m = { 0 };
	check("task_get_bootstrap_port", task_get_bootstrap_port(mach_task_self(), &parent));
	m.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
	m.head.msgh_size = offsetof(port_message_t, trailer);
	m.head.msgh_remote_port = parent;
	m.body.msgh_descriptor_count = 1;
	m.task.name = mach_task_self();
	m.task.disposition = MACH_MSG_TYPE_COPY_SEND;
	m.task.type = MACH_MSG_PORT_DESCRIPTOR;
	check("mach_msg (child)", mach_msg(&m.head, MACH_SEND_MSG, m.head.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL));
	for (;;) {
		pthread_t t[4];
		for (int i = 0; i < 4; i++)
			pthread_create(&t[i], NULL, count, NULL);
		for (int i = 0; i < 4; i++)
			pthread_join(t[i], NULL);
	}
}

int main(int argc, char **argv)
{
	int rounds = argc > 1 ? atoi(argv[1]) : 1000, ran = 0, stuck = 0;
	mach_port_t port, bootstrap;
	port_message_t m = { 0 };

	setvbuf(stdout, NULL, _IONBF, 0);
	steps = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);
	check("mach_port_allocate", mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port));
	check("mach_port_insert_right", mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND));
	check("task_get_bootstrap_port", task_get_bootstrap_port(mach_task_self(), &bootstrap));
	check("task_set_bootstrap_port", task_set_bootstrap_port(mach_task_self(), port));
	pid_t pid = fork();
	if (pid == 0) {
		child();
		_exit(1);
	}
	check("task_set_bootstrap_port", task_set_bootstrap_port(mach_task_self(), bootstrap));
	kern_return_t kr = mach_msg(&m.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(m), port, 10000, MACH_PORT_NULL);
	if (kr != KERN_SUCCESS)
		kill(pid, SIGKILL);
	check("mach_msg (parent)", kr);
	mach_port_t task = m.task.name;

	for (int i = 0; i < rounds; i++) {
		usleep(100 + i * 37 % 1000);
		kr = task_suspend(task);
		if (kr != KERN_SUCCESS)
			kill(pid, SIGKILL);
		check("task_suspend", kr);
		// a thread on its way back to the kernel may take a last step on another processor
		usleep(500);
		unsigned long before = *steps;
		usleep(3000);
		if (*steps != before)
			ran++;
		before = *steps;
		check("task_resume", task_resume(task));
		int wait = 0;
		while (*steps == before && ++wait < 5000)
			usleep(1000);
		if (*steps == before) {
			stuck++;
			break;
		}
	}
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	printf("rounds %d ran while suspended %d did not go on %d\n", rounds, ran, stuck);
	return ran || stuck;
}
