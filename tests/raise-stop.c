// Guest test: SIGSTOP sent with raise() and pthread_kill() stops the process, also if every signal is blocked, and a
// SIGCONT sent once it is stopped ends the stop. waitpid() reports both.
//   clang raise-stop.c -o raise-stop && ./raise-stop
// Passes on macOS 26.7.3.
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;

static int wait_for(pid_t pid, int options, int *status) {
	for (int i = 0; i < 1000; i++) {
		if (waitpid(pid, status, options | WNOHANG) == pid) {
			return 1;
		}
		usleep(1000);
	}
	return 0;
}

static void check(const char *what, int blocked, int other_thread) {
	int status = 0;
	pid_t pid = fork();

	if (pid == 0) {
		sigset_t all;
		sigfillset(&all);
		if (blocked) {
			sigprocmask(SIG_SETMASK, &all, NULL);
		}
		if (other_thread) {
			pthread_t thread;
			pthread_create(&thread, NULL, (void *(*)(void *)) sleep, (void *) 10);
			usleep(10000);
			pthread_kill(thread, SIGSTOP);
			usleep(100000);
		} else {
			raise(SIGSTOP);
		}
		_exit(7);
	}

	int stopped = wait_for(pid, WUNTRACED, &status) && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP;
	int exited = 0;
	if (stopped) {
		kill(pid, SIGCONT);
		exited = wait_for(pid, 0, &status) && WIFEXITED(status) && WEXITSTATUS(status) == 7;
	}
	kill(pid, SIGKILL);
	waitpid(pid, &status, 0);
	printf("%s %s: stopped %d, went on %d\n", stopped && exited ? "PASS" : "FAIL", what, stopped, exited);
	failures += !(stopped && exited);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	check("raise()", 0, 0);
	check("raise() with every signal blocked", 1, 0);
	check("pthread_kill() of another thread", 0, 1);
	check("pthread_kill() of another thread with every signal blocked", 1, 1);
	return failures != 0;
}
