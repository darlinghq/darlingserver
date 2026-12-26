// A process that ends as it starts to be watched (EVFILT_PROC, NOTE_EXIT) is either reported by an event or refused.
// Four threads fork children that end after 0 to 400 us and watch each at about that time, for 20 s.
// Prints how many exits were reported, how many registrations were refused (with ESRCH and with another error),
// and how many children were never reported.
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/event.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int reported, refused, otherErrors, lost;
static time_t end;

static long microseconds(void) {
	struct timeval now;
	gettimeofday(&now, NULL);
	return now.tv_sec * 1000000L + now.tv_usec;
}

static void watch(int kq, pid_t pid) {
	struct timespec wait = { 3, 0 };
	struct kevent change, event;

	EV_SET(&change, pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_ONESHOT, NOTE_EXIT, 0, NULL);
	if (kevent(kq, &change, 1, NULL, 0, NULL) < 0) {
		__sync_fetch_and_add(errno == ESRCH ? &refused : &otherErrors, 1);
	} else if (kevent(kq, NULL, 0, &event, 1, &wait) == 1 && event.ident == (uintptr_t) pid) {
		__sync_fetch_and_add(&reported, 1);
	} else {
		__sync_fetch_and_add(&lost, 1);
		change.flags = EV_DELETE;
		kevent(kq, &change, 1, NULL, 0, NULL);
	}
	waitpid(pid, NULL, 0);
}

static void* run(void* argument) {
	unsigned seed = (unsigned) (long) argument;
	int kq = kqueue();

	while (time(NULL) < end && lost < 5) {
		long until = microseconds() + rand_r(&seed) % 400;
		pid_t pid = fork();
		if (pid == 0) {
			while (microseconds() < until);
			_exit(0);
		}
		if (pid < 0) {
			perror("fork");
			exit(2);
		}
		usleep(rand_r(&seed) % 2000);
		watch(kq, pid);
	}
	return NULL;
}

int main(void) {
	pthread_t threads[4];

	end = time(NULL) + 20;
	for (long i = 0; i < 4; i++) {
		pthread_create(&threads[i], NULL, run, (void*) (i + 1));
	}
	for (int i = 0; i < 4; i++) {
		pthread_join(threads[i], NULL);
	}
	printf("reported %d refused %d other-errors %d lost %d\n", reported, refused, otherErrors, lost);
	return lost ? 1 : 0;
}
