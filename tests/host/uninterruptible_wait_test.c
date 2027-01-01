// A signal, or the death of the process, that arrives while a thread is in an uninterruptible wait must not end the wait
// (THREAD_UNINT; XNU's clear_wait_internal() refuses it). The call goes on, and its next interruptible wait is
// interrupted instead. The functions are the real ones of duct-tape/src/thread.c and locks.c; the hook that suspends the
// thread plays what happens meanwhile, in a fixed order.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include UNINTERRUPTIBLE_WAIT_DEFS_INC

typedef int wait_result_t, wait_interrupt_t, kern_return_t, boolean_t, spl_t, waitq_options_t, libsimple_lock_t;
typedef int block_hint_t, dtape_mutex_t, dtape_condvar_t;
typedef void* event_t;
typedef void (*thread_continue_t)(void*, wait_result_t);
struct waitq { int unused; };
typedef struct thread {
	int state, sched_flags, wait_timer_active;
	bool wait_timer_is_set, at_safe_point;
	wait_result_t wait_result;
	block_hint_t block_hint, pending_block_hint;
	struct waitq* waitq;
	thread_continue_t continuation;
	void* parameter;
	unsigned long long thread_id;
} *thread_t;
typedef struct dtape_thread {
	void* context;
	bool wakeup_pending, interrupt_deferred, wait_restart, suspension_dying;
	libsimple_lock_t block_suspend_gate, suspension_gate;
	dtape_mutex_t suspension_mutex;
	dtape_condvar_t suspension_condvar;
	struct thread xnu_thread;
} dtape_thread_t;

#define TRUE 1
#define FALSE 0
#define KERN_SUCCESS 0
#define KERN_FAILURE 5
#define KERN_NOT_WAITING 48
#define NSEC_PER_USEC 1000
#define THREAD_CONTINUE_NULL ((thread_continue_t)0)
#define WQ_OPTION_NONE 0
#define __unused __attribute__((unused))
#define __improbable(x) (x)
#define panic(...) (printf(__VA_ARGS__), printf("\n"), exit(1))
#define assert(x) ((x) ? (void)0 : (void)(asserted = #x))
#define assert_thread_magic(x) ((void)0)
#define splsched() 0
#define splx(s) ((void)(s))
#define delay(x) ((void)0)
#define machine_timeout_suspended() 0
#define cpu_number() 0
static uint32_t LockTimeOutUsec = 1;
enum { kThreadWaitNone };

static dtape_thread_t self;
static const char* asserted;
static int failures;

static void lock(int* l) { if (*l) { printf("FAIL a lock is taken twice\n"); exit(1); } *l = 1; }
static void unlock(int* l) { if (!*l) { printf("FAIL a free lock is released\n"); exit(1); } *l = 0; }
#define libsimple_lock_lock lock
#define libsimple_lock_unlock unlock
#define dtape_mutex_lock lock
#define dtape_mutex_unlock unlock
static void dtape_condvar_signal(dtape_condvar_t* condvar, size_t count) {}
static int thread_locked;
static void thread_lock(thread_t thread) { lock(&thread_locked); }
static void thread_unlock(thread_t thread) { unlock(&thread_locked); }
static dtape_thread_t* dtape_thread_for_xnu_thread(thread_t thread) { return &self; }
static bool waitq_pull_thread_locked(struct waitq* waitq, thread_t thread) { thread->waitq = NULL; return true; }
static void dtape_thread_cancel_wait_timer_locked(thread_t thread) {
	thread->wait_timer_active -= thread->wait_timer_is_set;
	thread->wait_timer_is_set = false;
}

static dtape_thread_t* hook_current_thread(void) { return &self; }
static void hook_thread_resume(void* context) {}
static void hook_thread_suspend(void* context, void (*continuation)(void*), void* parameter, libsimple_lock_t* unlock_me);
static void thread_continuation_callback(void* context) {}
static struct {
	dtape_thread_t* (*current_thread)(void);
	void (*thread_resume)(void*);
	void (*thread_suspend)(void*, void (*)(void*), void*, libsimple_lock_t*);
} hooks = {hook_current_thread, hook_thread_resume, hook_thread_suspend}, *dtape_hooks = &hooks;

wait_result_t thread_mark_wait_locked(thread_t thread, wait_interrupt_t interruptible);
wait_result_t thread_block_parameter(thread_continue_t continuation, void* parameter);
#define thread_block(continuation) thread_block_parameter(continuation, NULL)
static wait_result_t assert_wait(event_t event, wait_interrupt_t interruptible) {
	static struct waitq waitq;
	thread_lock(&self.xnu_thread);
	wait_result_t result = thread_mark_wait_locked(&self.xnu_thread, interruptible);
	self.xnu_thread.waitq = result == THREAD_WAITING ? &waitq : NULL;
	thread_unlock(&self.xnu_thread);
	return result;
}
static wait_result_t assert_wait_timeout(event_t event, wait_interrupt_t interruptible, uint32_t interval, uint32_t scale) {
	wait_result_t result = assert_wait(event, interruptible);
	self.xnu_thread.wait_timer_is_set = result == THREAD_WAITING;
	self.xnu_thread.wait_timer_active += result == THREAD_WAITING;
	return result;
}

#define MAX_COLLISION_COUNTS 1
#define MAX_COLLISION 1
static unsigned int max_collision_count[MAX_COLLISION_COUNTS];
static uint32_t collision_backoffs[MAX_COLLISION] = {10};

#include UNINTERRUPTIBLE_WAIT_FNS_INC

static enum { SIGNAL, TRANSPARENT, DEATH } event;
static enum { WHILE_SUSPENDED, WHILE_RUNNING, BEFORE } end;
static int suspensions;

// the timer of the wait, or without one a wakeup, which takes the thread off its queue and then calls thread_go()
static void end_wait(void) {
	if (self.xnu_thread.wait_timer_is_set) {
		thread_timer_expire(&self.xnu_thread, NULL);
	} else if (self.xnu_thread.waitq) {
		self.xnu_thread.waitq = NULL;
		thread_lock(&self.xnu_thread);
		thread_go(&self.xnu_thread, THREAD_AWAKENED, WQ_OPTION_NONE);
		thread_unlock(&self.xnu_thread);
	}
}

static void hook_thread_suspend(void* context, void (*continuation)(void*), void* parameter, libsimple_lock_t* unlock_me) {
	self.xnu_thread.state &= ~TH_RUN;
	unlock(unlock_me);
	if (++suspensions > 3) {
		printf("FAIL the wait never ends\n");
		exit(1);
	}
	if (suspensions == 1) {
		if (end == BEFORE) {
			end_wait();
		}
		if (event == DEATH) {
			// on the main loop; the server then resumes the thread
			dtape_thread_dying(&self);
			dtape_thread_entering(&self);
		} else {
			// in the thread's own interrupt_enter call, which then goes on with the interrupted one
			dtape_thread_entering(&self);
			dtape_thread_sigexc_enter(&self, event == TRANSPARENT);
		}
		if (end == WHILE_RUNNING) {
			end_wait();
		}
	} else {
		end_wait();
		dtape_thread_entering(&self);
	}
}

static void check(bool ok, const char* what) {
	static const char* const events[] = {"signal", "transparent interrupt", "death"};
	static const char* const ends[] = {"later", "before the thread waits again", "before it"};
	printf("%s %s, the wait's end comes %s: %s\n", ok ? "ok  " : "FAIL", events[event], ends[end], what);
	failures += !ok;
}

static void reset(void) {
	memset(&self, 0, sizeof(self));
	self.xnu_thread.state = TH_RUN;
	suspensions = 0;
	asserted = NULL;
}

int main(void) {
	for (event = SIGNAL; event <= DEATH; ++event) {
		for (end = WHILE_SUSPENDED; end <= BEFORE; ++end) {
			reset();
			mutex_pause(0);
			check(!asserted, asserted ? asserted : "mutex_pause() waited until its timeout");
			check(!(self.xnu_thread.state & (TH_WAIT | TH_UNINT)) && !self.xnu_thread.wait_timer_active, "the wait is over");

			wait_result_t next = assert_wait_timeout(&self, THREAD_INTERRUPTIBLE, 1, 1);
			check(next == (event == TRANSPARENT ? THREAD_WAITING : THREAD_INTERRUPTED), "the next interruptible wait");

			reset();
			assert_wait(&self, THREAD_UNINT);
			check(thread_block(THREAD_CONTINUE_NULL) == THREAD_AWAKENED, "a wait without a timeout lasts until its wakeup");
		}

		end = WHILE_SUSPENDED;
		reset();
		assert_wait_timeout(&self, THREAD_INTERRUPTIBLE, 1, 1);
		check(thread_block(THREAD_CONTINUE_NULL) == THREAD_INTERRUPTED && suspensions == 1, "an interruptible wait is interrupted at once");
	}
	return failures != 0;
}
