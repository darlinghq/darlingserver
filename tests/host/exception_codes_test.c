// Feeds the signal number, si_code and address of each kind of Linux fault to the real
// dtape_thread_process_signal(), cut out of duct-tape/src/thread.c by tests/host/exception-codes-inc.sh,
// captures the exception it raises, and checks it and the BSD signal that the real ux_exception() makes of it
// when no handler takes the exception. On x86 it also checks the real debug register code: which debug states
// thread_set_state() accepts and how it fixes them up, the breakpoints it arms for them and the errors it reports
// when they cannot be armed, and the dr6 a debug trap leaves.
#define __DARLING__ 1
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <darlingserver/duct-tape/types.h>

typedef int kern_return_t;
typedef uint64_t user_addr_t;

typedef int64_t mach_exception_data_type_t;
typedef int64_t mach_exception_code_t;
typedef int64_t mach_exception_subcode_t;
typedef int mach_msg_type_number_t;
typedef int exception_type_t;

typedef struct thread { int suspend_count; } *thread_t;
// ARM_DEBUG_STATE64 (<mach/arm/_structs.h>)
typedef struct {
	uint64_t bvr[16];
	uint64_t bcr[16];
	uint64_t wvr[16];
	uint64_t wcr[16];
	uint64_t mdscr_el1;
} dtape_arm64_debug_state_t;
#if defined(__aarch64__)
// the Mach ARM64 thread state (<mach/arm/_structs.h>)
typedef struct { uint64_t x[29]; uint64_t fp, lr, sp, pc; uint32_t cpsr, flags; } dtape_arm64_thread_state_t;
#include <darlingserver/duct-tape/arm64-step.h>
#endif
#define thread_lock(thread) ((void)(thread))
#define thread_unlock(thread) ((void)(thread))
typedef struct dtape_thread {
	bool processing_signal;
	void* context;
	struct thread xnu_thread;
	int suspension_mutex, suspension_condvar, suspension_gate;
	bool debug_state_set;
	uint64_t debug_state[8];
	dtape_arm64_debug_state_t arm_debug_state;
#if defined(__aarch64__)
	uint64_t step_targets[2];
	unsigned step_target_count;
	bool step_armed;
#endif
} dtape_thread_t;
#define dtape_mutex_lock(mutex) ((void)(mutex))
#define dtape_mutex_unlock(mutex) ((void)(mutex))
#define dtape_condvar_signal(condvar, count) ((void)(condvar), (void)(count))
typedef enum { dserver_rpc_architecture_x86_64, dserver_rpc_architecture_arm64 } dserver_rpc_architecture_t;
#if defined(__aarch64__)
#define HOST_ARCHITECTURE dserver_rpc_architecture_arm64
#else
#define HOST_ARCHITECTURE dserver_rpc_architecture_x86_64
#endif
typedef struct dtape_task {
	dserver_rpc_architecture_t architecture;
	bool has_sigexc;
	int sigexc_stop_lock;
	unsigned sigexc_stops;
	int sigexc_stop_signal;
	bool sigexc_stop_unreported;
} dtape_task_t;
#define libsimple_lock_lock(lock) ((void)(lock))
#define libsimple_lock_unlock(lock) ((void)(lock))

static dtape_task_t task = { .architecture = HOST_ARCHITECTURE };
static dtape_task_t* dtape_task_for_thread(dtape_thread_t* thread) { (void)thread; return &task; }

static int raised, raised_exception;
static mach_exception_data_type_t raised_codes[2];

static void exception_triage_thread(exception_type_t exception, mach_exception_data_type_t* codes,
		mach_msg_type_number_t count, thread_t thread) {
	(void)thread;
	raised++;
	raised_exception = exception;
	raised_codes[0] = codes[0];
	raised_codes[1] = count > 1 ? codes[1] : 0;
}

// what the debugger's exception handler answers, and the signal its wait4() reports while it holds the exception
static kern_return_t handler_result;
static int reported_while_held;
static int reported_stop(void);
static kern_return_t bsd_exception(exception_type_t exception, mach_exception_data_type_t* codes, mach_msg_type_number_t count) {
	exception_triage_thread(exception, codes, count, NULL);
	reported_while_held = reported_while_held == -1 ? reported_stop() : 0;
	return handler_result;
}

static int pending_signal;
static void set_pending_signal(void* context, int signal) { (void)context; pending_signal = signal; }

// the breakpoints darlingserver was asked to arm, and what it answers
static dtape_hw_breakpoint_t armed[DTAPE_HW_BREAKPOINT_COUNT];
static int arm_calls, arm_result;
static int set_hw_breakpoints(void* context, const dtape_hw_breakpoint_t breakpoints[DTAPE_HW_BREAKPOINT_COUNT]) {
	(void)context;
	arm_calls++;
	memcpy(armed, breakpoints, sizeof(armed));
	return arm_result;
}

// the host signal that sends a running thread through its handler
#define LINUX_SIGRTMIN 32
static int signals_sent;
static int send_host_signal(void* context, int signal) {
	(void)context;
	signals_sent += signal == LINUX_SIGRTMIN;
	return 0;
}

static const struct {
	int (*thread_send_signal)(void*, int);
	void (*thread_set_pending_signal)(void*, int);
	int (*thread_set_hw_breakpoints)(void*, const dtape_hw_breakpoint_t*);
} hooks = { .thread_send_signal = send_host_signal, .thread_set_pending_signal = set_pending_signal, .thread_set_hw_breakpoints = set_hw_breakpoints };
static const typeof(hooks)* dtape_hooks = &hooks;

#define dtape_log_debug(...) ((void)0)
#define dtape_log_warning(...) ((void)0)
#define dtape_log_error(...) ((void)0)

// the guest's memory as copyin() reads it: one instruction at insn_address, nothing else mapped
static uint64_t insn_address;
static uint32_t insn;
static int copyin(uint64_t address, void* out, size_t size) {
	if (address != insn_address || size != sizeof(insn))
		return 14; // EFAULT
	memcpy(out, &insn, size);
	return 0;
}
#define dtape_stub(...) ((void)0)

#include EXCEPTION_CODES_INC

#if defined(__aarch64__)
#define ALIGN_CODE EXC_ARM_DA_ALIGN
#else
#define ALIGN_CODE EXC_I386_ALIGNFLT
#endif

// the si_code values of Linux faults (asm-generic/siginfo.h)
enum { SEGV_MAPERR_ = 1, SEGV_ACCERR_ = 2, SEGV_PKUERR_ = 4, BUS_ADRALN_ = 1, BUS_ADRERR_ = 2, BUS_OBJERR_ = 3 };

static int failures;

static void check_thread(dtape_thread_t* threadp, const char* what, int linux_signal, int si_code, uintptr_t address,
		int exception, mach_exception_data_type_t code, mach_exception_data_type_t subcode, int bsd_signal) {
	dtape_thread_t thread = {0};
	if (!threadp)
		threadp = &thread;
	raised = 0;
	dtape_thread_process_signal(threadp, 0, linux_signal, si_code, address);
	int signal = raised ? ux_exception(raised_exception, raised_codes[0], raised_codes[1]) : 0;
	if (raised != 1 || raised_exception != exception || raised_codes[0] != code || raised_codes[1] != subcode
			|| signal != bsd_signal) {
		printf("FAIL: %s: got exception %d, code %#llx, subcode %#llx, signal %d; "
				"expected exception %d, code %#llx, subcode %#llx, signal %d\n", what,
				raised_exception, (long long)raised_codes[0], (long long)raised_codes[1], signal,
				exception, (long long)code, (long long)subcode, bsd_signal);
		failures++;
	}
}

static void check(const char* what, int linux_signal, int si_code, uintptr_t address,
		int exception, mach_exception_data_type_t code, mach_exception_data_type_t subcode, int bsd_signal) {
	check_thread(NULL, what, linux_signal, si_code, address, exception, code, subcode, bsd_signal);
}

static int reported_stop(void) {
	int signal = 0;
	return dtape_task_take_sigexc_stop(&task, &signal) ? signal : 0;
}

#define CHECK(cond, ...) do { if (!(cond)) { printf("FAIL: " __VA_ARGS__); printf("\n"); failures++; } } while (0)

// a signal sent to a process attached with PT_ATTACHEXC; returns the signal its thread goes on with
static int send_signal(int signal) {
	dtape_thread_t thread = {0};
	raised = pending_signal = 0;
	dtape_thread_process_signal(&thread, signal, 0, LINUX_SI_USER, 0);
	CHECK(raised == 1 && raised_exception == EXC_SOFTWARE && raised_codes[0] == EXC_SOFT_SIGNAL && raised_codes[1] == signal,
		"signal %d raised exception %d with codes %lld, %lld", signal, raised_exception, (long long)raised_codes[0], (long long)raised_codes[1]);
	return pending_signal;
}

static void test_signal_stops(void) {
	dtape_task_set_sigexc_enabled(&task, true);

	// a debugger that takes the exceptions: the stop is there while it holds one, once, and over with its reply
	handler_result = KERN_SUCCESS;
	reported_while_held = -1;
	CHECK(send_signal(SIGUSR1) == 0, "a signal the debugger took was delivered");
	CHECK(reported_while_held == SIGUSR1 && reported_stop() == 0, "held exception: stop %d reported, or reported again", reported_while_held);
	send_signal(SIGUSR1);
	CHECK(reported_stop() == 0, "a stop the debugger ended is still reported");

	// no handler, as on macOS 26.7.3: the signal is delivered, and the last stop reported once
	handler_result = KERN_FAILURE;
	CHECK(send_signal(SIGSTOP) == 0, "the SIGSTOP of an attach was delivered");
	int stop = reported_stop();
	CHECK(stop == SIGSTOP && reported_stop() == 0, "attach: stop %d reported, or reported twice", stop);
	CHECK(send_signal(SIGUSR1) == SIGUSR1, "SIGUSR1 was not delivered");
	CHECK(send_signal(SIGUSR2) == SIGUSR2, "SIGUSR2 was not delivered");
	stop = reported_stop();
	CHECK(stop == SIGUSR2 && reported_stop() == 0, "two signals: stop %d reported, or reported twice", stop);

	// a detach ends a stop nobody waited for
	send_signal(SIGUSR1);
	dtape_task_set_sigexc_enabled(&task, false);
	CHECK(reported_stop() == 0, "a stop is reported after a detach");
	// PT_ATTACHEXC sends its SIGSTOP before it enables the exceptions, which are still on if the last tracer just ended
	dtape_task_set_sigexc_enabled(&task, true);
	send_signal(SIGSTOP);
	dtape_task_set_sigexc_enabled(&task, true);
	CHECK(reported_stop() == SIGSTOP, "the stop of an attach is lost when it comes before the enabling");
	dtape_task_set_sigexc_enabled(&task, false);
	CHECK(task.sigexc_stops == 0, "%u stops left", task.sigexc_stops);
}

// an arm64 task has the ARM codes on any host, a translated one too: a BRK's subcode is its address (XNU
// osfmk/arm64/sleh.c), and subcode 0 is a single step to a debugger
static void test_arm64_codes(void) {
	enum { TRAP_BRKPT_ = 1, TRAP_TRACE_ = 2, ILL_ILLOPC_ = 1 };
	const uintptr_t pc = 0x100004000;
	dtape_thread_t thread = {0};
	task.architecture = dserver_rpc_architecture_arm64;
	thread.arm_debug_state.mdscr_el1 = 1;
	check_thread(&thread, "arm64 brk", LINUX_SIGTRAP, TRAP_BRKPT_, pc, EXC_BREAKPOINT, EXC_ARM_BREAKPOINT, pc, SIGTRAP);
	CHECK(thread.arm_debug_state.mdscr_el1 == 1, "SS cleared by a brk");
	check("arm64 undefined instruction", LINUX_SIGILL, ILL_ILLOPC_, pc, EXC_BAD_INSTRUCTION, EXC_ARM_UNDEFINED, 0, SIGILL);
	check("arm64 alignment", LINUX_SIGBUS, BUS_ADRALN_, pc, EXC_BAD_ACCESS, EXC_ARM_DA_ALIGN, 0, SIGBUS);
#if !defined(__aarch64__)
	// the translation's own single step
	check_thread(&thread, "arm64 single step", LINUX_SIGTRAP, TRAP_TRACE_, pc + 4, EXC_BREAKPOINT, EXC_ARM_BREAKPOINT, 0, SIGTRAP);
	CHECK(thread.arm_debug_state.mdscr_el1 == 0, "SS still set after the step");
#endif
	task.architecture = HOST_ARCHITECTURE;
}

#if !defined(__aarch64__)
// ARM_DEBUG_STATE64 of a translated thread is kept for the translation, which a running thread is told of with a signal;
// a stopped thread, or one with SS only, is not
static void test_translated_debug_state(void) {
	dtape_thread_t thread = {0};
	dtape_arm64_debug_state_t state = {0};
	state.mdscr_el1 = ~0ull;
	state.bvr[2] = 0x4003;
	CHECK(dtape_thread_set_arm_debug_state64(&thread, &state) == KERN_SUCCESS, "SS is refused");
	CHECK(thread.arm_debug_state.mdscr_el1 == 1 && thread.arm_debug_state.bvr[2] == 0x4000, "SS %#llx, bvr %#llx",
		(unsigned long long)thread.arm_debug_state.mdscr_el1, (unsigned long long)thread.arm_debug_state.bvr[2]);

	CHECK(signals_sent == 0, "a signal for SS");

	// the last breakpoint register, and a watchpoint with an address mask
	state.bcr[15] = 0x1e0 | (3 << 14) | 1;
	state.wcr[1] = (12 << 24) | (0xff << 5) | (2 << 3) | 1;
	CHECK(dtape_thread_set_arm_debug_state64(&thread, &state) == KERN_SUCCESS, "enabled registers are refused");
	CHECK(thread.arm_debug_state.bcr[15] == (0x1e0 | (2 << 1) | 1), "bcr %#llx", (unsigned long long)thread.arm_debug_state.bcr[15]);
	CHECK(thread.arm_debug_state.wcr[1] == ((12 << 24) | (0xff << 5) | (2 << 3) | (2 << 1) | 1), "wcr %#llx",
		(unsigned long long)thread.arm_debug_state.wcr[1]);
	CHECK(signals_sent == 1, "%d signals to a running thread, want 1", signals_sent);
	thread.processing_signal = true;
	CHECK(dtape_thread_set_arm_debug_state64(&thread, &state) == KERN_SUCCESS && signals_sent == 1, "a signal to a stopped thread");
	thread.processing_signal = false;
	thread.xnu_thread.suspend_count = 1;
	CHECK(dtape_thread_set_arm_debug_state64(&thread, &state) == KERN_SUCCESS && signals_sent == 1, "a signal to a suspended thread");
	thread.xnu_thread.suspend_count = 0;
	state.bcr[15] = 0;
	state.wcr[1] = 0;
	CHECK(dtape_thread_set_arm_debug_state64(&thread, &state) == KERN_SUCCESS && signals_sent == 2, "no signal to disarm a running thread");
	state.wcr[1] = 1 << 20;
	CHECK(dtape_thread_set_arm_debug_state64(&thread, &state) == KERN_PROTECTION_FAILURE, "a linked watchpoint is accepted");
	CHECK(thread.arm_debug_state.mdscr_el1 == 1 && thread.arm_debug_state.wcr[1] == (2 << 1), "a refused state was kept");

	// nothing enabled reads as zero
	memset(&state, 0, sizeof(state));
	state.bvr[2] = 0x4000;
	CHECK(dtape_thread_set_arm_debug_state64(&thread, &state) == KERN_SUCCESS && thread.arm_debug_state.mdscr_el1 == 0
		&& thread.arm_debug_state.bvr[2] == 0 && thread.arm_debug_state.wcr[1] == 0, "a disabled state was kept");
}

// dr7 for one slot: local enable, condition (R/W bits) and length bits
static uint64_t dr7_slot(int slot, int rw, int len_bits) {
	return (1ull << (slot * 2)) | ((uint64_t)rw << (16 + slot * 4)) | ((uint64_t)len_bits << (18 + slot * 4));
}

static bool valid(uint64_t dr7, uint64_t dr0, bool is64) {
	uint64_t dr[8] = { dr0, 0, 0, 0, 0, 0, 0, dr7 };
	return dtape_debug_state_validate(dr, is64);
}

// dtape_debug_state_validate(), as XNU's dr7d_is_valid() and debug_state_is_valid64(), and macOS 10.14.4 and 26.7.3
// (which also refuse an I/O breakpoint that is not enabled)
static void test_validate(void) {
	CHECK(valid(0, 0, true), "an empty state is refused");
	CHECK(!valid(2ull << 16, 0, true), "an I/O breakpoint (R/W 10) that is not enabled is accepted");
	CHECK(!valid(dr7_slot(0, 2, 0), 0x1000, false), "an enabled I/O breakpoint is accepted");
	CHECK(!valid(0x2, 0x1000, true), "a global enable is accepted");
	CHECK(!valid(dr7_slot(1, 0, 3), 0x1000, true), "an instruction breakpoint with a length is accepted");
	CHECK(!valid(dr7_slot(0, 1, 3), VM_MAX_PAGE_ADDRESS, true), "an enabled address beyond user space is accepted");
	CHECK(valid(dr7_slot(0, 1, 3) & ~1ull, VM_MAX_PAGE_ADDRESS, true), "a disabled address beyond user space is refused");
	CHECK(valid(dr7_slot(0, 1, 3), 0xfffff000, false), "a 32-bit address is refused");

	uint64_t dr[8] = { 0x1001, 0x2002, 0x3003, 0x4004, 5, 6, 0xffff0ff0, 0xffffffffffff0000ull | (1 << 11) | (1 << 14) };
	CHECK(dtape_debug_state_validate(dr, true), "the reserved bits test state is refused");
	CHECK(dr[7] == 0xffff0400ull, "dr7 fixed up to %llx, want 0xffff0400 (bit 10 set; 11, 12, 14, 15 and 32-63 clear)",
		(unsigned long long)dr[7]);
	CHECK(dr[4] == 0 && dr[5] == 0, "dr4 and dr5 are kept");
	CHECK(dr[0] == 0x1001 && dr[6] == 0xffff0ff0, "dr0 or dr6 changed");

	uint64_t dr32[8] = { 0x1234567801ull, 0, 0, 0, 0, 0, 0, 0 };
	CHECK(dtape_debug_state_validate(dr32, false) && dr32[0] == 0x34567801ull, "a 32-bit state keeps %llx, want 0x34567801",
		(unsigned long long)dr32[0]);
}

// dtape_thread_set_debug_state(): the breakpoints it arms, and the errors it reports
static void test_arming(void) {
	dtape_thread_t thread = {0};
	uint64_t dr[8] = { 0x1003, 0x2000, 0x3005, 0x4000, 0, 0, 0, 0 };
	// slot 0: write, length bits 11 (4 bytes); slot 1: read/write, 10 (8 bytes); slot 2: execute;
	// slot 3: read/write, 01 (2 bytes), not enabled
	dr[7] = dr7_slot(0, 1, 3) | dr7_slot(1, 3, 2) | dr7_slot(2, 0, 0) | (dr7_slot(3, 3, 1) & ~(1ull << 6));
	CHECK(dtape_debug_state_validate(dr, true), "the arming test state is refused");

	arm_calls = 0;
	arm_result = 0;
	CHECK(dtape_thread_set_debug_state(&thread, dr) == KERN_SUCCESS, "arming failed");
	CHECK(arm_calls == 1, "%d arming calls, want 1", arm_calls);
	CHECK(armed[0].enabled && armed[0].condition == dtape_hw_breakpoint_write && armed[0].length == 4 && armed[0].address == 0x1003,
		"slot 0: enabled %d condition %d length %d address %llx", armed[0].enabled, armed[0].condition, armed[0].length,
		(unsigned long long)armed[0].address);
	CHECK(armed[1].enabled && armed[1].condition == dtape_hw_breakpoint_read_write && armed[1].length == 8,
		"slot 1: enabled %d condition %d length %d", armed[1].enabled, armed[1].condition, armed[1].length);
	CHECK(armed[2].enabled && armed[2].condition == dtape_hw_breakpoint_execute && armed[2].length == 1 && armed[2].address == 0x3005,
		"slot 2: enabled %d condition %d length %d", armed[2].enabled, armed[2].condition, armed[2].length);
	CHECK(!armed[3].enabled && armed[3].length == 2, "slot 3: enabled %d length %d", armed[3].enabled, armed[3].length);
	CHECK(thread.debug_state_set && memcmp(thread.debug_state, dr, sizeof(dr)) == 0, "the state was not stored");

	static const struct { int error; kern_return_t kr; } errors[] = {
		{ 13 /* EACCES */, KERN_NOT_SUPPORTED }, { 1 /* EPERM */, KERN_NOT_SUPPORTED }, { 2 /* ENOENT */, KERN_NOT_SUPPORTED },
		{ 95 /* EOPNOTSUPP */, KERN_NOT_SUPPORTED }, { 28 /* ENOSPC */, KERN_NO_SPACE }, { 22 /* EINVAL */, KERN_INVALID_ARGUMENT },
		// a thread that is gone, as XNU's thread_set_state() answers for a thread that is no longer active
		{ 3 /* ESRCH */, KERN_TERMINATED }, { 5 /* EIO */, KERN_FAILURE },
	};
	for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
		dtape_thread_t other = {0};
		arm_result = -errors[i].error;
		kern_return_t kr = dtape_thread_set_debug_state(&other, dr);
		CHECK(kr == errors[i].kr, "errno %d gives %d, want %d", errors[i].error, kr, errors[i].kr);
		CHECK(!other.debug_state_set && other.debug_state[7] == 0, "errno %d: the state was stored", errors[i].error);
	}
	arm_result = 0;
}

// a debug trap: EXC_BREAKPOINT with EXC_I386_SGL and subcode 0, and dr6 as macOS 10.14.4 and 26.7.3 report it after a
// watchpoint hit (0xffff0ff0 with the slot's bit) or as XNU sets it after a single step (BS)
static void test_debug_traps(void) {
	enum { TRAP_TRACE_ = 2, TRAP_HWBKPT_ = 4, TRAP_PERF_ = 6 };
	dtape_thread_t thread = {0};
	uint64_t dr[8] = { 0x1003, 0x2000, 0x3005, 0x2000, 0, 0, 0, 0 };
	dr[7] = dr7_slot(0, 1, 3) | dr7_slot(1, 3, 2) | dr7_slot(2, 0, 0);
	CHECK(dtape_debug_state_validate(dr, true) && dtape_thread_set_debug_state(&thread, dr) == KERN_SUCCESS, "arming failed");

	// the event's SIGTRAP carries the address the event watches: the slot's, rounded down to its length
	check_thread(&thread, "watchpoint hit", LINUX_SIGTRAP, TRAP_PERF_, 0x1000, EXC_BREAKPOINT, EXC_I386_SGL, 0, SIGTRAP);
	CHECK(thread.debug_state[6] == 0xffff0ff1ull, "dr6 after slot 0 hit: %llx, want 0xffff0ff1", (unsigned long long)thread.debug_state[6]);
	// slot 3 watches the same address but is not enabled
	check_thread(&thread, "watchpoint hit", LINUX_SIGTRAP, TRAP_PERF_, 0x2000, EXC_BREAKPOINT, EXC_I386_SGL, 0, SIGTRAP);
	CHECK(thread.debug_state[6] == 0xffff0ff2ull, "dr6 after slot 1 hit: %llx, want 0xffff0ff2 (replaced)", (unsigned long long)thread.debug_state[6]);
	check_thread(&thread, "instruction breakpoint", LINUX_SIGTRAP, TRAP_PERF_, 0x3005, EXC_BREAKPOINT, EXC_I386_SGL, 0, SIGTRAP);
	CHECK(thread.debug_state[6] == 0xffff0ff4ull, "dr6 after slot 2 hit: %llx, want 0xffff0ff4", (unsigned long long)thread.debug_state[6]);
	check_thread(&thread, "ptrace hardware breakpoint", LINUX_SIGTRAP, TRAP_HWBKPT_, 0x1000, EXC_BREAKPOINT, EXC_I386_SGL, 0, SIGTRAP);
	CHECK(thread.debug_state[6] == 0xffff0ff1ull, "dr6 after a ptrace hit: %llx", (unsigned long long)thread.debug_state[6]);
	check_thread(&thread, "single step", LINUX_SIGTRAP, TRAP_TRACE_, 0, EXC_BREAKPOINT, EXC_I386_SGL, 0, SIGTRAP);
	CHECK(thread.debug_state[6] == 0xffff4ff0ull, "dr6 after a single step: %llx, want 0xffff4ff0", (unsigned long long)thread.debug_state[6]);
	thread.debug_state[6] = 0;
	check_thread(&thread, "int3", LINUX_SIGTRAP, LINUX_SI_KERNEL, 0, EXC_BREAKPOINT, EXC_I386_BPT, 0, SIGTRAP);
	CHECK(thread.debug_state[6] == 0, "dr6 changed by an int3: %llx", (unsigned long long)thread.debug_state[6]);

	// a thread that never had a debug state keeps reading it as zero
	dtape_thread_t plain = {0};
	check_thread(&plain, "single step without debug state", LINUX_SIGTRAP, TRAP_TRACE_, 0, EXC_BREAKPOINT, EXC_I386_SGL, 0, SIGTRAP);
	CHECK(plain.debug_state[6] == 0, "dr6 set for a thread without debug state: %llx", (unsigned long long)plain.debug_state[6]);
}
#endif

// a hit of a hardware breakpoint or watchpoint armed through ARM_DEBUG_STATE64 (the SIGTRAP carries the slot's address,
// or the accessed one): EXC_BREAKPOINT with EXC_ARM_BREAKPOINT and the pc, or EXC_ARM_DA_DEBUG and the watched address,
// as XNU's handle_breakpoint() and handle_watchpoint() (osfmk/arm64/sleh.c) report them
static void test_arm64_debug_traps(void) {
#if defined(__aarch64__)
	enum { TRAP_HIT = 6 }; // TRAP_PERF, the event's
#else
	enum { TRAP_HIT = 4 }; // TRAP_HWBKPT, the translation's
#endif
	dtape_thread_t thread = {0};
	task.architecture = dserver_rpc_architecture_arm64;
	// breakpoint register 3 at 0x4000 (enabled, EL0, BAS 0b1111)
	thread.arm_debug_state.bvr[3] = 0x4000;
	thread.arm_debug_state.bcr[3] = 0x1e0 | (2 << 1) | 1;
	// watchpoint register 1 on the upper word of the doubleword at 0x8000 (BAS 0b11110000, store)
	thread.arm_debug_state.wvr[1] = 0x8000;
	thread.arm_debug_state.wcr[1] = (0xf0 << 5) | (2 << 3) | (2 << 1) | 1;

	check_thread(&thread, "arm64 breakpoint hit", LINUX_SIGTRAP, TRAP_HIT, 0x4000, EXC_BREAKPOINT, EXC_ARM_BREAKPOINT, 0x4000, SIGTRAP);
	check_thread(&thread, "arm64 watchpoint hit", LINUX_SIGTRAP, TRAP_HIT, 0x8004, EXC_BREAKPOINT, EXC_ARM_DA_DEBUG, 0x8004, SIGTRAP);

	// no enabled register claims the address (disarmed after the host queued the signal): no exception
	raised = 0;
	dtape_thread_process_signal(&thread, 0, LINUX_SIGTRAP, TRAP_HIT, 0x8000);
	CHECK(raised == 0, "an unclaimed hardware breakpoint trap raised an exception");

	// a watched region of 4 KiB
	thread.arm_debug_state.wcr[1] = (12 << 24) | (0xff << 5) | (3 << 3) | (2 << 1) | 1;
	check_thread(&thread, "arm64 watched region hit", LINUX_SIGTRAP, TRAP_HIT, 0x8ff0, EXC_BREAKPOINT, EXC_ARM_DA_DEBUG, 0x8ff0, SIGTRAP);
	raised = 0;
	dtape_thread_process_signal(&thread, 0, LINUX_SIGTRAP, TRAP_HIT, 0x9000);
	CHECK(raised == 0, "a trap behind the watched region raised an exception");
	task.architecture = HOST_ARCHITECTURE;
}

#if defined(__aarch64__)
// MDSCR_EL1.SS: execute breakpoints on the successors of the instruction at pc in the registers the debugger leaves
// free, then one EXC_BREAKPOINT {EXC_ARM_BREAKPOINT, 0} at either, which clears SS as XNU's handle_sw_step_debug() does
static void test_arm64_single_step(void) {
	enum { TRAP_PERF_ = 6 };
	dtape_thread_t thread = {0};
	dtape_arm64_thread_state_t state = {0};
	// the debugger's breakpoint register 0 at 0x4000, as in test_arm64_debug_traps()
	thread.arm_debug_state.bvr[0] = 0x4000;
	thread.arm_debug_state.bcr[0] = 0x1e0 | (2 << 1) | 1;
	thread.arm_debug_state.mdscr_el1 = 1;
	// b.eq .+12 at 0x4000: taken 0x400c, fall-through 0x4004
	state.pc = insn_address = 0x4000;
	insn = 0x54000060;

	arm_calls = 0;
	arm_result = 0;
	dtape_thread_arm_step(&thread, &state);
	CHECK(arm_calls == 1 && thread.step_armed && thread.step_target_count == 2, "step not armed: %d calls, armed %d, %u targets",
		arm_calls, thread.step_armed, thread.step_target_count);
	CHECK(armed[0].enabled && armed[0].address == 0x4000, "the debugger's breakpoint 0 was not kept");
	CHECK(armed[1].enabled && armed[1].condition == dtape_hw_breakpoint_execute && armed[1].length == 4 && armed[1].address == 0x400c
		&& armed[2].enabled && armed[2].address == 0x4004 && !armed[3].enabled,
		"step slots: %d %#llx, %d %#llx", armed[1].enabled, (unsigned long long)armed[1].address, armed[2].enabled,
		(unsigned long long)armed[2].address);

	// leaving user code disarms the step slots and keeps the debugger's
	dtape_thread_arm_debug_slots(&thread, false);
	CHECK(armed[0].enabled && !armed[1].enabled && !armed[2].enabled, "step slots still armed in the handler");

	// an S2C interrupt's handler uploads no thread state: the remembered targets are armed again
	dtape_thread_arm_step(&thread, NULL);
	CHECK(arm_calls == 3 && thread.step_target_count == 2 && armed[1].address == 0x400c && armed[2].address == 0x4004,
		"step not re-armed without a thread state: %d calls, %u targets", arm_calls, thread.step_target_count);
	dtape_thread_arm_debug_slots(&thread, false);

	// the debugger's breakpoint at 0x4000 is no step target; a step target that is also a debugger breakpoint is a step
	check_thread(&thread, "breakpoint while stepping", LINUX_SIGTRAP, TRAP_PERF_, 0x4000, EXC_BREAKPOINT, EXC_ARM_BREAKPOINT, 0x4000, SIGTRAP);
	CHECK(thread.arm_debug_state.mdscr_el1 == 1, "SS cleared by a breakpoint hit");
	thread.step_targets[0] = 0x4000;
	check_thread(&thread, "step onto a breakpoint", LINUX_SIGTRAP, TRAP_PERF_, 0x4000, EXC_BREAKPOINT, EXC_ARM_BREAKPOINT, 0, SIGTRAP);
	CHECK(thread.arm_debug_state.mdscr_el1 == 0 && thread.step_target_count == 0, "SS %llu, %u targets after the step",
		(unsigned long long)thread.arm_debug_state.mdscr_el1, thread.step_target_count);
	// forgotten: the next hit there is the debugger's breakpoint
	check_thread(&thread, "breakpoint after the step", LINUX_SIGTRAP, TRAP_PERF_, 0x4000, EXC_BREAKPOINT, EXC_ARM_BREAKPOINT, 0x4000, SIGTRAP);

	thread.arm_debug_state.mdscr_el1 = 1;
	dtape_thread_arm_step(&thread, &state);
	check_thread(&thread, "step to the fall-through", LINUX_SIGTRAP, TRAP_PERF_, 0x4004, EXC_BREAKPOINT, EXC_ARM_BREAKPOINT, 0, SIGTRAP);
	CHECK(thread.arm_debug_state.mdscr_el1 == 0, "SS still set after the step");

	// a branch to itself: armed on pc when taken (it fires at once, as running it would report), else on pc+4 only
	thread.arm_debug_state.mdscr_el1 = 1;
	insn = 0x54000001; // b.ne .
	dtape_thread_arm_step(&thread, &state);
	CHECK(thread.step_target_count == 1 && armed[1].address == 0x4000 && !armed[2].enabled, "taken b.ne . armed %#llx",
		(unsigned long long)armed[1].address);
	state.cpsr = 0x40000000; // Z
	dtape_thread_arm_step(&thread, &state);
	CHECK(thread.step_target_count == 1 && armed[1].address == 0x4004 && !armed[2].enabled, "untaken b.ne . armed %#llx",
		(unsigned long long)armed[1].address);
	state.cpsr = 0;
	insn = 0x54000060;
	thread.arm_debug_state.mdscr_el1 = 0;

	// without SS nothing is armed or remembered
	arm_calls = 0;
	thread.step_targets[0] = 0x4004;
	thread.step_target_count = 1;
	dtape_thread_arm_step(&thread, &state);
	CHECK(arm_calls == 0 && thread.step_target_count == 0, "armed without SS");

	// without a thread state and with no step in progress there is nothing to arm
	thread.arm_debug_state.mdscr_el1 = 1;
	arm_calls = 0;
	dtape_thread_arm_step(&thread, NULL);
	CHECK(arm_calls == 0 && thread.step_target_count == 0, "armed with no thread state and no remembered step");

	// the host refuses, or the instruction cannot be read: SS stays set and no step is remembered to be reported
	thread.arm_debug_state.mdscr_el1 = 1;
	thread.step_armed = false;
	arm_result = -28; // ENOSPC
	dtape_thread_arm_step(&thread, &state);
	CHECK(!thread.step_armed && thread.step_target_count == 0 && thread.arm_debug_state.mdscr_el1 == 1, "a refused step was kept");
	arm_result = 0;
	state.pc = 0x8000;
	dtape_thread_arm_step(&thread, &state);
	CHECK(!thread.step_armed && thread.step_target_count == 0, "a step at an unreadable pc was armed");
	raised = 0;
	dtape_thread_process_signal(&thread, 0, LINUX_SIGTRAP, TRAP_PERF_, 0x8004);
	CHECK(raised == 0, "a trap at a step target that was never armed raised an exception");

	// every breakpoint register taken by the debugger: no space for the step
	for (int i = 0; i < 16; i++) {
		thread.arm_debug_state.bvr[i] = 0x10000 + 4 * i;
		thread.arm_debug_state.bcr[i] = 0x1e0 | (2 << 1) | 1;
	}
	state.pc = 0x4000;
	arm_calls = 0;
	dtape_thread_arm_step(&thread, &state);
	CHECK(arm_calls == 0 && !thread.step_armed && thread.step_target_count == 0, "a step with no free register was armed");
}
#endif

int main(void) {
	test_signal_stops();
	const uintptr_t a = 0x7f0012345000;

	// observed on macOS 27 (x86_64 under Rosetta, and arm64) with a thread exception port and a
	// sigaction handler: unmapped page, PROT_NONE page or write to a read-only page, file mapping past EOF
	check("unmapped page", LINUX_SIGSEGV, SEGV_MAPERR_, a, EXC_BAD_ACCESS, KERN_INVALID_ADDRESS, a, SIGSEGV);
	check("page without access", LINUX_SIGSEGV, SEGV_ACCERR_, a, EXC_BAD_ACCESS, KERN_PROTECTION_FAILURE, a, SIGBUS);
	check("file mapping past EOF", LINUX_SIGBUS, BUS_ADRERR_, a, EXC_BAD_ACCESS, KERN_MEMORY_ERROR, a, SIGBUS);

	// by analogy: a protection key denies access like page protection, and an object error is a failure of the
	// memory object like a read past EOF
	check("protection key", LINUX_SIGSEGV, SEGV_PKUERR_, a, EXC_BAD_ACCESS, KERN_PROTECTION_FAILURE, a, SIGBUS);
	check("object error", LINUX_SIGBUS, BUS_OBJERR_, a, EXC_BAD_ACCESS, KERN_MEMORY_ERROR, a, SIGBUS);

	// unchanged: general protection faults (no address) and alignment faults
	check("general protection", LINUX_SIGSEGV, LINUX_SI_KERNEL, 0, EXC_BAD_ACCESS, KERN_INVALID_ADDRESS, 0, SIGSEGV);
	check("alignment", LINUX_SIGBUS, BUS_ADRALN_, a, EXC_BAD_ACCESS, ALIGN_CODE, 0, SIGBUS);

	test_arm64_codes();
#if !defined(__aarch64__)
	test_translated_debug_state();
	test_arm64_debug_traps();
	test_validate();
	test_arming();
	test_debug_traps();
#else
	test_arm64_debug_traps();
	test_arm64_single_step();
#endif

	if (failures == 0)
		printf("PASS exception codes\n");
	return failures != 0;
}
