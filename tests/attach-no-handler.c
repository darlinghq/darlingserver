// Guest test: a process attached with PT_ATTACHEXC by a tracer without an exception port runs on, gets its signals, and
// has the last stop reported once by waitpid(). Passes on macOS 26.7.3 (as root).
//   clang attach-no-handler.c -o attach-no-handler && ./attach-no-handler
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile long *shared; // [0] counts while the child runs, [1] counts SIGUSR1
static int failures;

static void usr1(int s) { shared[1]++; }
static void usr2(int s) {}

static void expect(const char *what, pid_t pid, int stop, long signals) {
	int status = 0, again = 0;
	long before = shared[0];
	usleep(300000);
	int runs = shared[0] != before;
	pid_t r = waitpid(pid, &status, WUNTRACED | WNOHANG), r2 = waitpid(pid, &again, WUNTRACED | WNOHANG);
	int ok = runs && shared[1] == signals && r2 == 0 &&
		(stop ? r == pid && WIFSTOPPED(status) && WSTOPSIG(status) == stop : r == 0);
	printf("%s %s: runs %d, SIGUSR1 %ld, waitpid %s %#x, then %s\n", ok ? "PASS" : "FAIL", what, runs, shared[1],
		r == pid ? "child" : r == 0 ? "0" : strerror(errno), status, r2 == 0 ? "0" : "child");
	failures += !ok;
}

static void call(const char *what, int result) {
	if (result != 0) {
		printf("FAIL %s: %s\n", what, strerror(errno));
		failures++;
	}
}

static pid_t attach(void) {
	shared[0] = shared[1] = 0;
	pid_t pid = fork();
	if (pid == 0) {
		signal(SIGUSR1, usr1);
		signal(SIGUSR2, usr2);
		alarm(60);
		for (;;) {
			shared[0]++;
			usleep(1000);
		}
	}
	usleep(200000);
	call("PT_ATTACHEXC", ptrace(PT_ATTACHEXC, pid, 0, 0));
	usleep(300000);
	return pid;
}

static void end(pid_t pid) {
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_SHARED, -1, 0);

	pid_t pid = attach();
	expect("attached", pid, SIGSTOP, 0);
	call("PT_CONTINUE", ptrace(PT_CONTINUE, pid, (caddr_t)1, 0));
	expect("continued", pid, 0, 0);
	kill(pid, SIGUSR1);
	expect("SIGUSR1", pid, SIGUSR1, 1);
	end(pid);

	pid = attach();
	call("PT_CONTINUE", ptrace(PT_CONTINUE, pid, (caddr_t)1, 0));
	expect("continued before any wait", pid, 0, 0);
	end(pid);

	pid = attach();
	kill(pid, SIGUSR1);
	usleep(300000);
	kill(pid, SIGUSR2);
	expect("two signals before any wait", pid, SIGUSR2, 1);
	end(pid);

	pid = attach();
	call("PT_DETACH", ptrace(PT_DETACH, pid, (caddr_t)1, 0));
	expect("detached before any wait", pid, 0, 0);
	end(pid);

	return failures != 0;
}
