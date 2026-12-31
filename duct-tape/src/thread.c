#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/thread.h>
#include <darlingserver/duct-tape/hooks.internal.h>
#include <darlingserver/duct-tape/log.h>
#include <darlingserver/duct-tape/psynch.h>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/duct-tape/memory.h>
#include <darlingserver/duct-tape/arm64-step.h>

#include <kern/thread.h>
#include <kern/ipc_tt.h>
#include <kern/policy_internal.h>
#include <kern/ledger.h>
#include <bank/bank_internal.h>
#include <kern/sched_urgency.h>
#include <kern/work_interval.h>
#include <kern/exc_guard.h>
#include <mach/thread_act.h>
#if defined(__aarch64__)
#include <mach/arm/thread_status.h>
#endif
// the codes of an exception are those of the task's architecture, not the host's
#include <mach/arm/exception.h>
#include <mach/i386/exception.h>
#include <sys/systm.h>
#include <sys/ux_exception.h>

#include <stdlib.h>

// On ARM64, arm/cpu_data.h defines current_thread() as a macro expanding to
// current_thread_fast(). We need to undef it because Darling defines its own
// current_thread() function and uses dtape_hooks->current_thread().
#ifdef current_thread
#undef current_thread
#endif

#include <rtsig.h>

#define LINUX_ENOSYS 38
#define LINUX_EFAULT 14
#define LINUX_EPERM 1
#define LINUX_ENOENT 2
#define LINUX_ESRCH 3
#define LINUX_EACCES 13
#define LINUX_ENODEV 19
#define LINUX_EINVAL 22
#define LINUX_ENOSPC 28
#define LINUX_EOPNOTSUPP 95

#define LINUX_SI_USER 0
#define LINUX_SI_KERNEL 0x80
#define LINUX_TRAP_BRKPT 1
#define LINUX_TRAP_TRACE 2
#define LINUX_TRAP_HWBKPT 4
#define LINUX_TRAP_PERF 6
#define LINUX_SEGV_ACCERR 2
#define LINUX_SEGV_PKUERR 4
#define LINUX_BUS_ADRERR 2
#define LINUX_BUS_OBJERR 3

#define LINUX_SIGSEGV 11
#define LINUX_SIGBUS 7
#define LINUX_SIGILL 4
#define LINUX_SIGFPE 8
#define LINUX_SIGTRAP 5

// Mach ARM flavors from <mach/arm/thread_status.h>. The names in the
// native headers are architecture-specific.
enum {
	DTAPE_ARM_THREAD_STATE = 1,
	DTAPE_ARM_THREAD_STATE64 = 6,
	DTAPE_ARM_DEBUG_STATE64 = 15,
	DTAPE_ARM_NEON_STATE64 = 17,
	DTAPE_ARM_THREAD_STATE64_COUNT = sizeof(dtape_arm64_thread_state_t) / sizeof(natural_t),
	DTAPE_ARM_NEON_STATE64_COUNT = sizeof(dtape_arm64_float_state_t) / sizeof(natural_t),
	DTAPE_ARM_DEBUG_STATE64_COUNT = sizeof(dtape_arm64_debug_state_t) / sizeof(natural_t),
};

// The software step bits of ARM_DEBUG_STATE64's mdscr_el1 and of a saved cpsr (PSTATE.SS)
#define DTAPE_ARM_MDSCR_SS 1ull
#define DTAPE_ARM_PSTATE_SS (1u << 21)
// Not a bit of the architecture (it is reserved in SPSR_EL1): the thread of a translated arm64 program resumes with
// breakpoint or watchpoint registers, which follow the vector state. The guest's signal handler (darling-xnu's sigexc.c)
// passes both on to the translation, which compares the registers itself.
#define DTAPE_ARM_PSTATE_DEBUG (1u << 27)

// The ARM_DEBUG_STATE64 registers (ARM Architecture Reference Manual, "AArch64 Debug registers"; XNU osfmk/arm64/status.c,
// machine_thread_set_state() and osfmk/arm/proc_reg.h)
#define DTAPE_ARM_DEBUG_REGISTERS 16
#define DTAPE_ARM_DBG_VR_ADDRESS_MASK64 0xFFFFFFFFFFFFFFFCull
#define DTAPE_ARM_DBG_CR_ENABLE 1ull
#define DTAPE_ARM_DBG_CR_MODE_CONTROL_USER (2ull << 1)
#define DTAPE_ARM_DBG_CR_BYTE_ADDRESS_SELECT_MASK 0x1E0ull
#define DTAPE_ARM_DBG_CR_ADDRESS_MASK_MASK 0x1F000000ull
#define DTAPE_ARM_DBGBCR_TYPE_MASK (1ull << 21)
#define DTAPE_ARM_DBG_CR_LINKED_MASK (1ull << 20)
#define DTAPE_ARM_DBGWCR_BYTE_ADDRESS_SELECT_MASK 0x1FE0ull
#define DTAPE_ARM_DBGWCR_ACCESS_CONTROL_MASK (3ull << 3)

// Mach ppc flavors from <mach/ppc/thread_status.h>.
enum {
	DTAPE_PPC_THREAD_STATE = 1,
	DTAPE_PPC_FLOAT_STATE = 2,
	DTAPE_PPC_EXCEPTION_STATE = 3,
	DTAPE_PPC_VECTOR_STATE = 4,
	DTAPE_PPC_THREAD_STATE_COUNT = sizeof(dtape_ppc_thread_state_t) / sizeof(natural_t),
	DTAPE_PPC_FLOAT_STATE_COUNT = sizeof(dtape_ppc_float_state_t) / sizeof(natural_t),
	DTAPE_PPC_EXCEPTION_STATE_COUNT = 8,
	DTAPE_PPC_VECTOR_STATE_COUNT = sizeof(dtape_ppc_vector_state_t) / sizeof(natural_t),
};
_Static_assert(sizeof(dtape_ppc_thread_state_t) == 160, "Mach ppc general register layout");
_Static_assert(sizeof(dtape_ppc_float_state_t) == 264, "Mach ppc float register layout");
_Static_assert(sizeof(dtape_ppc_vector_state_t) == 576, "Mach ppc vector register layout");

// Mach x86 flavors from <mach/i386/thread_status.h>, likewise guest ABI on an arm64 server.
enum {
	DTAPE_X86_THREAD_STATE32 = 1,
	DTAPE_X86_FLOAT_STATE32 = 2,
	DTAPE_X86_THREAD_STATE64 = 4,
	DTAPE_X86_FLOAT_STATE64 = 5,
	DTAPE_X86_THREAD_STATE32_COUNT = sizeof(dtape_x86_thread_state32_t) / sizeof(natural_t),
	DTAPE_X86_FLOAT_STATE32_COUNT = sizeof(dtape_x86_float_state32_t) / sizeof(natural_t),
	DTAPE_X86_THREAD_STATE64_COUNT = sizeof(dtape_x86_thread_state64_t) / sizeof(natural_t),
	DTAPE_X86_FLOAT_STATE64_COUNT = sizeof(dtape_x86_float_state64_t) / sizeof(natural_t),
};
_Static_assert(sizeof(dtape_x86_thread_state32_t) == 64, "Mach x86 32-bit general register layout");
_Static_assert(sizeof(dtape_x86_thread_state64_t) == 168, "Mach x86 64-bit general register layout");
_Static_assert(sizeof(dtape_x86_float_state32_t) == 524, "Mach x86 32-bit FPU register layout");
_Static_assert(sizeof(dtape_x86_float_state64_t) == 524, "Mach x86 64-bit FPU register layout");
#if __x86_64__ || __i386__
_Static_assert(DTAPE_X86_THREAD_STATE32 == x86_THREAD_STATE32, "Mach x86 thread state flavor");
_Static_assert(DTAPE_X86_FLOAT_STATE32 == x86_FLOAT_STATE32, "Mach x86 float state flavor");
_Static_assert(DTAPE_X86_THREAD_STATE64 == x86_THREAD_STATE64, "Mach x86 thread state flavor");
_Static_assert(DTAPE_X86_FLOAT_STATE64 == x86_FLOAT_STATE64, "Mach x86 float state flavor");
#endif
_Static_assert(sizeof(dtape_arm64_thread_state_t) == 272, "Mach ARM64 general register layout");
_Static_assert(sizeof(dtape_arm64_float_state_t) == 528, "Mach ARM64 vector register layout");
#if __aarch64__
_Static_assert(DTAPE_ARM_THREAD_STATE64 == ARM_THREAD_STATE64, "Mach ARM64 thread state flavor");
_Static_assert(DTAPE_ARM_NEON_STATE64 == ARM_NEON_STATE64, "Mach ARM64 NEON state flavor");
_Static_assert(DTAPE_ARM_THREAD_STATE64_COUNT == ARM_THREAD_STATE64_COUNT, "Mach ARM64 thread state count");
_Static_assert(DTAPE_ARM_NEON_STATE64_COUNT == ARM_NEON_STATE64_COUNT, "Mach ARM64 NEON state count");
_Static_assert(DTAPE_ARM_THREAD_STATE == ARM_THREAD_STATE, "Mach ARM unified thread state flavor");
_Static_assert(DTAPE_ARM_DEBUG_STATE64 == ARM_DEBUG_STATE64, "Mach ARM64 debug state flavor");
_Static_assert(DTAPE_ARM_DEBUG_STATE64_COUNT == ARM_DEBUG_STATE64_COUNT, "Mach ARM64 debug state count");
#endif

// stub
uint32_t sched_mach_factor = 0;

// stub
const qos_policy_params_t thread_qos_policy_params;

// stub
int thread_max = CONFIG_THREAD_MAX;

kern_return_t thread_set_state(register thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t state_count);

kern_return_t thread_get_state(thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t* state_count);

thread_t current_thread(void);

dtape_thread_t* dtape_thread_create(dtape_task_t* task, uint64_t nsid, void* context) {
	dtape_thread_t* thread = calloc(1, sizeof(dtape_thread_t));
	if (!thread) {
		return NULL;
	}

	thread->context = context;
	thread->processing_signal = false;
	thread->kobject_restart_allowed = false;
	thread->kept_descriptor = NULL;
	thread->kobject_restart_requested = false;
	thread->reserved_regions = NULL;
	thread->reserved_region_count = 0;
	thread->receive_restart_allowed = false;
	thread->client_frees_ool = false;
	thread->ool_copied_in = false;
	thread->held_receives = NULL;
	thread->bank_cpu_sample_valid = false;
	thread->sq_local_wait = false;
	thread->sq_local_wait_result = false;
	thread->name = NULL;
	thread->user_name[0] = '\0';
	thread->waiting_suspended = false;
	thread->debug_state_set = false;
	memset(thread->debug_state, 0, sizeof(thread->debug_state));
	thread->wakeup_pending = false;
	thread->interrupt_deferred = false;
	thread->wait_restart = false;
	libsimple_lock_init(&thread->block_suspend_gate);
	libsimple_lock_init(&thread->suspension_gate);
	thread->parked_suspended = false;
	thread->suspension_dying = false;
	LIST_INIT(&thread->user_states);
	dtape_mutex_init(&thread->suspension_mutex);
	dtape_condvar_init(&thread->suspension_condvar);
	memset(&thread->xnu_thread, 0, sizeof(thread->xnu_thread));
	memset(&thread->kwe, 0, sizeof(thread->kwe));
	thread->uu_flag = 0;

	memset(&thread->default_state, 0, sizeof(thread->default_state));
	LIST_INSERT_HEAD(&thread->user_states, &thread->default_state, link);

	// this next section uses code adapted from XNU's thread_create_internal() in osfmk/kern/thread.c

	thread->xnu_thread.wait_result = THREAD_WAITING;
	thread->xnu_thread.options = THREAD_ABORTSAFE;
	thread->xnu_thread.state = TH_RUN;

	os_ref_init_count(&thread->xnu_thread.ref_count, NULL, 1);

	thread->xnu_thread.task = &task->xnu_task;

	thread_lock_init(&thread->xnu_thread);
	wake_lock_init(&thread->xnu_thread);

	lck_mtx_init(&thread->xnu_thread.mutex, LCK_GRP_NULL, LCK_ATTR_NULL);

	ipc_thread_init(&thread->xnu_thread, IPC_THREAD_INIT_NONE);

	task_lock(&task->xnu_task);

	task_reference_internal(&task->xnu_task);

	queue_enter(&task->xnu_task.threads, &thread->xnu_thread, thread_t, task_threads);
	task->xnu_task.thread_count++;

	os_atomic_inc(&task->xnu_task.active_thread_count, relaxed);

	thread->xnu_thread.active = true;

	thread->xnu_thread.turnstile = turnstile_alloc();

	// a task's hold is one hold on each of its threads (task_hold_locked()), so a thread that joins a suspended task
	// takes it, too. the signal waits: a new thread blocks all signals until it has checked in
	if (task->xnu_task.suspend_count > 0) {
		thread_hold(&thread->xnu_thread);
	}

	task_unlock(&task->xnu_task);

	thread->xnu_thread.thread_id = nsid;

	thread->xnu_thread.map = task->xnu_task.map;

	timer_call_setup(&thread->xnu_thread.wait_timer, thread_timer_expire, &thread->xnu_thread);

	dtape_psynch_thread_init(thread);

	return thread;
};

// defined below: cancels a pending wait timer; a running expiration drops its own reference
// under the thread lock, so it must not be waited for while that lock is held
static void dtape_thread_cancel_wait_timer_locked(thread_t xthread);

void dtape_thread_destroy(dtape_thread_t* thread) {
	dtape_log_debug("%llu: thread being destroyed", thread->xnu_thread.thread_id);

	dtape_psynch_thread_destroy(thread);
	dtape_thread_release_kept_descriptor(thread);
	dtape_thread_abandon_held_receives(thread);
	dtape_work_interval_thread_dispose(&thread->xnu_thread);

	// this next section uses code adapted from XNU's thread_deallocate_complete() in osfmk/kern/thread.c

	bank_swap_thread_bank_ledger(&thread->xnu_thread, LEDGER_NULL);
	ipc_thread_disable(&thread->xnu_thread);
	ipc_thread_terminate(&thread->xnu_thread);

	if (thread->xnu_thread.turnstile) {
		turnstile_deallocate(thread->xnu_thread.turnstile);
	}

	if (IPC_VOUCHER_NULL != thread->xnu_thread.ith_voucher) {
		ipc_voucher_release(thread->xnu_thread.ith_voucher);
	}

	thread_lock(&thread->xnu_thread);

	/*
	 *	Cancel wait timer, and wait for
	 *	concurrent expirations.
	 */
	dtape_thread_cancel_wait_timer_locked(&thread->xnu_thread);

	// An expiration that is already running drops its own reference under this lock, so waiting for it
	// while holding the lock deadlocks. Release the lock while waiting for those expirations.
	while (thread->xnu_thread.wait_timer_active > 0) {
		thread_unlock(&thread->xnu_thread);
		delay(1);
		thread_lock(&thread->xnu_thread);
	}

	// pull the thread from any waitqs it might have been waiting on
	thread->xnu_thread.state |= TH_TERMINATE;
	thread->xnu_thread.state &= ~(TH_UNINT);
	clear_wait_internal(&thread->xnu_thread, THREAD_INTERRUPTED);

	thread_unlock(&thread->xnu_thread);

	lck_mtx_destroy(&thread->xnu_thread.mutex, LCK_GRP_NULL);

	// remove this thread from the task's thread list
	task_lock(thread->xnu_thread.task);
	queue_remove(&thread->xnu_thread.task->threads, &thread->xnu_thread, thread_t, task_threads);
	thread->xnu_thread.task->thread_count--;
	task_unlock(thread->xnu_thread.task);

	task_deallocate(thread->xnu_thread.task);

	dtape_hooks->thread_context_dispose(thread->context);

	free(thread);
};

void dtape_thread_entering(dtape_thread_t* thread) {
	// a running thread is not waiting.
	// an uninterruptible wait stays: a thread resumed although nobody ended its wait is still on the wait queue and goes
	// back to waiting (see thread_block_parameter()), and that wait must still not be interrupted. its timer can fire
	// before the thread is back, and clear_wait_internal() only ends the wait of a thread with TH_WAIT. ending a wait
	// clears both.
	if (!(thread->xnu_thread.state & TH_UNINT)) {
		thread->xnu_thread.state &= ~TH_WAIT;
	}
	thread->xnu_thread.state |= TH_RUN;
	thread->xnu_thread.block_hint = kThreadWaitNone;
};

void dtape_thread_exiting(dtape_thread_t* thread) {
	thread->xnu_thread.state &= ~TH_RUN;
};

void dtape_thread_set_handles(dtape_thread_t* thread, uintptr_t pthread_handle, uintptr_t dispatch_qaddr) {
	thread_lock(&thread->xnu_thread);
	thread->pthread_handle = pthread_handle;
	thread->dispatch_qaddr = dispatch_qaddr;
	thread_unlock(&thread->xnu_thread);
};

uintptr_t dtape_thread_pthread_handle(dtape_thread_t* thread) {
	thread_lock(&thread->xnu_thread);
	uintptr_t handle = thread->pthread_handle;
	thread_unlock(&thread->xnu_thread);
	return handle;
};

// Copies a thread name, cut to fit and always terminated. Not strlcpy: the duct tape links against the host's C
// library, and glibc before 2.38 (Debian 12, which the host archives are built on) has none.
static void dtape_copy_thread_name(char* destination, const char* source, size_t size) {
	size_t i = 0;
	if (size == 0) {
		return;
	}
	for (; i + 1 < size && source[i] != '\0'; ++i) {
		destination[i] = source[i];
	}
	destination[i] = '\0';
};

void dtape_thread_set_user_name(dtape_thread_t* thread, const char* name) {
	thread_lock(&thread->xnu_thread);
	dtape_copy_thread_name(thread->user_name, name, sizeof(thread->user_name));
	thread_unlock(&thread->xnu_thread);
};

bool dtape_thread_user_info(dtape_thread_t* thread, uint64_t key, bool by_id, dtape_thread_user_info_t* out) {
	thread_extended_info_data_t info;
	mach_msg_type_number_t count = THREAD_EXTENDED_INFO_COUNT;

	thread_lock(&thread->xnu_thread);
	bool matches = key == (by_id ? thread->xnu_thread.thread_id : thread->pthread_handle);
	thread_unlock(&thread->xnu_thread);

	if (!matches || thread_info(&thread->xnu_thread, THREAD_EXTENDED_INFO, (thread_info_t)&info, &count) != KERN_SUCCESS) {
		return false;
	}

	out->user_time = info.pth_user_time;
	out->system_time = info.pth_system_time;
	out->policy = info.pth_policy;
	out->run_state = info.pth_run_state;
	out->current_priority = info.pth_curpri;
	out->priority = info.pth_priority;
	out->max_priority = info.pth_maxpriority;
	_Static_assert(sizeof(out->name) == sizeof(info.pth_name), "one length of a thread's name");
	memcpy(out->name, info.pth_name, sizeof(out->name));
	return true;
};

dtape_thread_t* dtape_thread_for_port(uint32_t thread_port) {
	thread_t xnu_thread = port_name_to_thread(thread_port, PORT_TO_THREAD_NONE);
	if (!xnu_thread) {
		return NULL;
	}
	// port_name_to_thread returns a reference on the thread upon success.
	// because we cannot take a reference on the duct-taped thread owner,
	// this reference is meaningless. therefore, we drop it.
	// we entrust our caller with the responsibility of ensuring it remains alive.
	thread_deallocate(xnu_thread);
	return dtape_thread_for_xnu_thread(xnu_thread);
};

void* dtape_thread_context(dtape_thread_t* thread) {
	return thread->context;
};

void dtape_thread_set_exception_state(dtape_thread_t* thread, const dtape_exception_state_t* state) {
	thread_lock(&thread->xnu_thread);
	dtape_thread_user_state_t* user_state = LIST_FIRST(&thread->user_states);
	user_state->has_exception_state = state != NULL;
	if (state) {
		user_state->exception_state = *state;
	}
	thread_unlock(&thread->xnu_thread);
};

// The caller's buffers have its build architecture's layout, not the task's under an emulator
// (x86_64 code in an arm64 task); with no conversion, the state is not transferred.
static bool dtape_thread_user_state_matches_task(dtape_task_t* task, dserver_rpc_architecture_t caller_architecture) {
	if (caller_architecture == task->architecture) {
		return true;
	}
	dtape_log_debug("caller architecture %d differs from task architecture %d: thread state transfer skipped", caller_architecture, task->architecture);
	return false;
};

#if !(__x86_64__ || __i386__)
// The x86 guest's saved registers on a server that is not x86: thread_set_state() and thread_get_state_internal()
// copy only the four flavors that the load and save of the guest's state use.
static kern_return_t dtape_thread_x86_state_set(dtape_thread_user_state_t* user_state, dserver_rpc_architecture_t architecture, int flavor, const void* state, mach_msg_type_number_t count) {
	bool is64 = architecture == dserver_rpc_architecture_x86_64;
	switch (flavor)
	{
		case DTAPE_X86_THREAD_STATE32:
			if (is64 || count < DTAPE_X86_THREAD_STATE32_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(&user_state->x86_thread_state.ts32, state, sizeof(user_state->x86_thread_state.ts32));
			return KERN_SUCCESS;
		case DTAPE_X86_THREAD_STATE64:
			if (!is64 || count < DTAPE_X86_THREAD_STATE64_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(&user_state->x86_thread_state.ts64, state, sizeof(user_state->x86_thread_state.ts64));
			return KERN_SUCCESS;
		case DTAPE_X86_FLOAT_STATE32:
			if (is64 || count < DTAPE_X86_FLOAT_STATE32_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(&user_state->x86_float_state.fs32, state, sizeof(user_state->x86_float_state.fs32));
			return KERN_SUCCESS;
		case DTAPE_X86_FLOAT_STATE64:
			if (!is64 || count < DTAPE_X86_FLOAT_STATE64_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(&user_state->x86_float_state.fs64, state, sizeof(user_state->x86_float_state.fs64));
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

static kern_return_t dtape_thread_x86_state_get(dtape_thread_user_state_t* user_state, dserver_rpc_architecture_t architecture, int flavor, void* state, mach_msg_type_number_t* count) {
	bool is64 = architecture == dserver_rpc_architecture_x86_64;
	switch (flavor)
	{
		case DTAPE_X86_THREAD_STATE32:
			if (is64 || *count < DTAPE_X86_THREAD_STATE32_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(state, &user_state->x86_thread_state.ts32, sizeof(user_state->x86_thread_state.ts32));
			*count = DTAPE_X86_THREAD_STATE32_COUNT;
			return KERN_SUCCESS;
		case DTAPE_X86_THREAD_STATE64:
			if (!is64 || *count < DTAPE_X86_THREAD_STATE64_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(state, &user_state->x86_thread_state.ts64, sizeof(user_state->x86_thread_state.ts64));
			*count = DTAPE_X86_THREAD_STATE64_COUNT;
			return KERN_SUCCESS;
		case DTAPE_X86_FLOAT_STATE32:
			if (is64 || *count < DTAPE_X86_FLOAT_STATE32_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(state, &user_state->x86_float_state.fs32, sizeof(user_state->x86_float_state.fs32));
			*count = DTAPE_X86_FLOAT_STATE32_COUNT;
			return KERN_SUCCESS;
		case DTAPE_X86_FLOAT_STATE64:
			if (!is64 || *count < DTAPE_X86_FLOAT_STATE64_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(state, &user_state->x86_float_state.fs64, sizeof(user_state->x86_float_state.fs64));
			*count = DTAPE_X86_FLOAT_STATE64_COUNT;
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
};
#endif

static kern_return_t dtape_thread_ppc_state_set(dtape_thread_user_state_t* user_state, int flavor, const void* state, mach_msg_type_number_t count) {
	switch (flavor)
	{
		case DTAPE_PPC_THREAD_STATE:
			if (count < DTAPE_PPC_THREAD_STATE_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(&user_state->ppc_thread_state, state, sizeof(user_state->ppc_thread_state));
			return KERN_SUCCESS;
		case DTAPE_PPC_FLOAT_STATE:
			if (count < DTAPE_PPC_FLOAT_STATE_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(&user_state->ppc_float_state, state, sizeof(user_state->ppc_float_state));
			return KERN_SUCCESS;
		case DTAPE_PPC_VECTOR_STATE:
			if (count < DTAPE_PPC_VECTOR_STATE_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(&user_state->ppc_vector_state, state, sizeof(user_state->ppc_vector_state));
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

static kern_return_t dtape_thread_ppc_state_get(dtape_thread_user_state_t* user_state, int flavor, void* state, mach_msg_type_number_t* count) {
	switch (flavor)
	{
		case DTAPE_PPC_THREAD_STATE:
			if (*count < DTAPE_PPC_THREAD_STATE_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(state, &user_state->ppc_thread_state, sizeof(user_state->ppc_thread_state));
			*count = DTAPE_PPC_THREAD_STATE_COUNT;
			return KERN_SUCCESS;
		case DTAPE_PPC_FLOAT_STATE:
			if (*count < DTAPE_PPC_FLOAT_STATE_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(state, &user_state->ppc_float_state, sizeof(user_state->ppc_float_state));
			*count = DTAPE_PPC_FLOAT_STATE_COUNT;
			return KERN_SUCCESS;
		case DTAPE_PPC_EXCEPTION_STATE:
		{
			// dar, dsisr, exception: zeros for a thread that is not handling an exception
			uint32_t* exception = state;

			if (*count < DTAPE_PPC_EXCEPTION_STATE_COUNT)
				return KERN_INVALID_ARGUMENT;
			memset(exception, 0, DTAPE_PPC_EXCEPTION_STATE_COUNT * sizeof(*exception));
			if (user_state->has_exception_state) {
				exception[0] = (uint32_t)user_state->exception_state.fault_address;
				exception[1] = user_state->exception_state.err;
				exception[2] = user_state->exception_state.trapno;
			}
			*count = DTAPE_PPC_EXCEPTION_STATE_COUNT;
			return KERN_SUCCESS;
		}
		case DTAPE_PPC_VECTOR_STATE:
			if (*count < DTAPE_PPC_VECTOR_STATE_COUNT)
				return KERN_INVALID_ARGUMENT;
			memcpy(state, &user_state->ppc_vector_state, sizeof(user_state->ppc_vector_state));
			*count = DTAPE_PPC_VECTOR_STATE_COUNT;
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

// A ppc guest's memory is big-endian; the saved state is host order, as the MIG stubs convert state arrays by NDR.
static void dtape_thread_ppc_swap_words(uint32_t* words, size_t count) {
	for (size_t i = 0; i < count; ++i) {
		words[i] = __builtin_bswap32(words[i]);
	}
};

// Logs once per architecture: a guest of an unsupported one hits this on every signal attempt.
static void dtape_thread_log_unimplemented_state(const char* function, dserver_rpc_architecture_t architecture) {
	static unsigned int logged = 0;
	unsigned int bit = 1u << architecture;
	if (!(__atomic_fetch_or(&logged, bit, __ATOMIC_RELAXED) & bit)) {
		dtape_log_error("%s() unimplemented for architecture: %d", function, architecture);
	}
};

int dtape_thread_load_state_from_user(dtape_thread_t* thread, dserver_rpc_architecture_t caller_architecture, uintptr_t thread_state_address, uintptr_t float_state_address) {
	dtape_task_t* task = dtape_task_for_thread(thread);

	if (!dtape_thread_user_state_matches_task(task, caller_architecture)) {
		return 0;
	}

	if (task->architecture == dserver_rpc_architecture_x86_64) {
		dtape_x86_thread_state64_t tstate;
		dtape_x86_float_state64_t fstate;

		if (copyin(thread_state_address, &tstate, sizeof(tstate)) || copyin(float_state_address, &fstate, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}

		thread_t current = current_thread();
		if (thread_set_state(current, DTAPE_X86_THREAD_STATE64, (thread_state_t) &tstate, DTAPE_X86_THREAD_STATE64_COUNT) != KERN_SUCCESS ||
			thread_set_state(current, DTAPE_X86_FLOAT_STATE64, (thread_state_t) &fstate, DTAPE_X86_FLOAT_STATE64_COUNT) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}
	} else if (task->architecture == dserver_rpc_architecture_i386) {
		dtape_x86_thread_state32_t tstate;
		dtape_x86_float_state32_t fstate;

		if (copyin(thread_state_address, &tstate, sizeof(tstate)) || copyin(float_state_address, &fstate, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}

		thread_t current = current_thread();
		if (thread_set_state(current, DTAPE_X86_THREAD_STATE32, (thread_state_t) &tstate, DTAPE_X86_THREAD_STATE32_COUNT) != KERN_SUCCESS ||
			thread_set_state(current, DTAPE_X86_FLOAT_STATE32, (thread_state_t) &fstate, DTAPE_X86_FLOAT_STATE32_COUNT) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}
	} else
	if (task->architecture == dserver_rpc_architecture_arm64) {
		dtape_arm64_thread_state_t tstate;
		dtape_arm64_float_state_t fstate;

		if (copyin(thread_state_address, &tstate, sizeof(tstate)) || copyin(float_state_address, &fstate, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}

		// no register of the program: a step that a signal came before, and that the debug registers are armed
		// (dtape_thread_save_state_to_user())
		tstate.cpsr &= ~(DTAPE_ARM_PSTATE_SS | DTAPE_ARM_PSTATE_DEBUG);

		thread_t current = current_thread();
		if (thread_set_state(current, DTAPE_ARM_THREAD_STATE64, (thread_state_t) &tstate, DTAPE_ARM_THREAD_STATE64_COUNT) != KERN_SUCCESS ||
			thread_set_state(current, DTAPE_ARM_NEON_STATE64, (thread_state_t) &fstate, DTAPE_ARM_NEON_STATE64_COUNT) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}
	} else if (task->architecture == dserver_rpc_architecture_ppc) {
		dtape_ppc_thread_state_t tstate;
		dtape_ppc_float_state_t fstate;
		dtape_ppc_vector_state_t vstate;

		// a ppc caller's float state is followed by its vector state
		if (copyin(thread_state_address, &tstate, sizeof(tstate)) || copyin(float_state_address, &fstate, sizeof(fstate)) ||
			copyin(float_state_address + sizeof(fstate), &vstate, sizeof(vstate))) {
			return -LINUX_EFAULT;
		}
		dtape_thread_ppc_swap_words(tstate.r, DTAPE_PPC_THREAD_STATE_COUNT);
		dtape_thread_ppc_swap_words(fstate.r, DTAPE_PPC_FLOAT_STATE_COUNT);
		dtape_thread_ppc_swap_words(vstate.r, DTAPE_PPC_VECTOR_STATE_COUNT);

		thread_t current = current_thread();
		if (thread_set_state(current, DTAPE_PPC_THREAD_STATE, (thread_state_t) &tstate, DTAPE_PPC_THREAD_STATE_COUNT) != KERN_SUCCESS ||
			thread_set_state(current, DTAPE_PPC_FLOAT_STATE, (thread_state_t) &fstate, DTAPE_PPC_FLOAT_STATE_COUNT) != KERN_SUCCESS ||
			thread_set_state(current, DTAPE_PPC_VECTOR_STATE, (thread_state_t) &vstate, DTAPE_PPC_VECTOR_STATE_COUNT) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}
	} else
	{
		dtape_thread_log_unimplemented_state("dtape_thread_load_state_from_user", task->architecture);
		return -LINUX_ENOSYS;
	}

	return 0;
};

#if !__aarch64__
static bool dtape_arm_debug_registers_enabled(const dtape_arm64_debug_state_t* state) {
	for (size_t i = 0; i < DTAPE_ARM_DEBUG_REGISTERS; ++i) {
		if ((state->bcr[i] | state->wcr[i]) & DTAPE_ARM_DBG_CR_ENABLE) {
			return true;
		}
	}
	return false;
};
#endif

int dtape_thread_save_state_to_user(dtape_thread_t* thread, dserver_rpc_architecture_t caller_architecture, uintptr_t thread_state_address, uintptr_t float_state_address) {
	dtape_task_t* task = dtape_task_for_thread(thread);

	if (!dtape_thread_user_state_matches_task(task, caller_architecture)) {
		return 0;
	}

	if (task->architecture == dserver_rpc_architecture_x86_64) {
		dtape_x86_thread_state64_t tstate;
		dtape_x86_float_state64_t fstate;
		mach_msg_type_number_t count;

		thread_t current = current_thread();
		count = DTAPE_X86_THREAD_STATE64_COUNT;
		if (thread_get_state(current, DTAPE_X86_THREAD_STATE64, (thread_state_t) &tstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

		count = DTAPE_X86_FLOAT_STATE64_COUNT;
		if (thread_get_state(current, DTAPE_X86_FLOAT_STATE64, (thread_state_t) &fstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

		if (copyout(&tstate, thread_state_address, sizeof(tstate)) || copyout(&fstate, float_state_address, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}
	} else if (task->architecture == dserver_rpc_architecture_i386) {
		dtape_x86_thread_state32_t tstate;
		dtape_x86_float_state32_t fstate;
		mach_msg_type_number_t count;

		thread_t current = current_thread();
		count = DTAPE_X86_THREAD_STATE32_COUNT;
		if (thread_get_state(current, DTAPE_X86_THREAD_STATE32, (thread_state_t) &tstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

		count = DTAPE_X86_FLOAT_STATE32_COUNT;
		if (thread_get_state(current, DTAPE_X86_FLOAT_STATE32, (thread_state_t) &fstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

		if (copyout(&tstate, thread_state_address, sizeof(tstate)) || copyout(&fstate, float_state_address, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}
	} else
	if (task->architecture == dserver_rpc_architecture_arm64) {
		dtape_arm64_thread_state_t tstate;
		dtape_arm64_float_state_t fstate;
		mach_msg_type_number_t count;

		thread_t current = current_thread();
		count = DTAPE_ARM_THREAD_STATE64_COUNT;
		if (thread_get_state(current, DTAPE_ARM_THREAD_STATE64, (thread_state_t) &tstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

		count = DTAPE_ARM_NEON_STATE64_COUNT;
		if (thread_get_state(current, DTAPE_ARM_NEON_STATE64, (thread_state_t) &fstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

#if !__aarch64__
		// the translation of an arm64 program runs one instruction of a thread that resumes with PSTATE.SS and then
		// raises SIGTRAP (TRAP_TRACE)
		dtape_arm64_debug_state_t debug;
		thread_lock(&thread->xnu_thread);
		debug = thread->arm_debug_state;
		thread_unlock(&thread->xnu_thread);
		if (debug.mdscr_el1 & DTAPE_ARM_MDSCR_SS) {
			tstate.cpsr |= DTAPE_ARM_PSTATE_SS;
		}
		if (dtape_arm_debug_registers_enabled(&debug)) {
			tstate.cpsr |= DTAPE_ARM_PSTATE_DEBUG;
			if (copyout(&debug, float_state_address + sizeof(fstate), offsetof(dtape_arm64_debug_state_t, mdscr_el1))) {
				return -LINUX_EFAULT;
			}
		}
#endif

		if (copyout(&tstate, thread_state_address, sizeof(tstate)) || copyout(&fstate, float_state_address, sizeof(fstate))) {
			return -LINUX_EFAULT;
		}
	} else if (task->architecture == dserver_rpc_architecture_ppc) {
		dtape_ppc_thread_state_t tstate;
		dtape_ppc_float_state_t fstate;
		dtape_ppc_vector_state_t vstate;
		mach_msg_type_number_t count;

		thread_t current = current_thread();
		count = DTAPE_PPC_THREAD_STATE_COUNT;
		if (thread_get_state(current, DTAPE_PPC_THREAD_STATE, (thread_state_t) &tstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

		count = DTAPE_PPC_FLOAT_STATE_COUNT;
		if (thread_get_state(current, DTAPE_PPC_FLOAT_STATE, (thread_state_t) &fstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

		count = DTAPE_PPC_VECTOR_STATE_COUNT;
		if (thread_get_state(current, DTAPE_PPC_VECTOR_STATE, (thread_state_t) &vstate, &count) != KERN_SUCCESS) {
			return -LINUX_EINVAL;
		}

		dtape_thread_ppc_swap_words(tstate.r, DTAPE_PPC_THREAD_STATE_COUNT);
		dtape_thread_ppc_swap_words(fstate.r, DTAPE_PPC_FLOAT_STATE_COUNT);
		dtape_thread_ppc_swap_words(vstate.r, DTAPE_PPC_VECTOR_STATE_COUNT);
		if (copyout(&tstate, thread_state_address, sizeof(tstate)) || copyout(&fstate, float_state_address, sizeof(fstate)) ||
			copyout(&vstate, float_state_address + sizeof(fstate), sizeof(vstate))) {
			return -LINUX_EFAULT;
		}
	} else
	{
		dtape_thread_log_unimplemented_state("dtape_thread_save_state_to_user", task->architecture);
		return -LINUX_ENOSYS;
	}

	return 0;
};

// Arms the thread's hardware breakpoints and watchpoints as given (darlingserver's thread_set_hw_breakpoints hook,
// which logs why they could not be armed; the previous ones then stay armed).
static kern_return_t dtape_thread_arm_hw_breakpoints(dtape_thread_t* thread, const dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT]) {
	int error = dtape_hooks->thread_set_hw_breakpoints(thread->context, slots);
	switch (-error) {
		case 0:
			return KERN_SUCCESS;
		case LINUX_ESRCH:
			// the thread is gone
			return KERN_TERMINATED;
		case LINUX_EINVAL:
			return KERN_INVALID_ARGUMENT;
		case LINUX_ENOSPC:
			// the CPU's debug registers are taken (by a debugger or perf on the host), or it has fewer than were asked for
			return KERN_NO_SPACE;
		case LINUX_EACCES:
		case LINUX_EPERM:
		case LINUX_ENOENT:
		case LINUX_ENODEV:
		case LINUX_EOPNOTSUPP:
		case LINUX_ENOSYS:
			// the host does not allow hardware breakpoint events, or has none
			return KERN_NOT_SUPPORTED;
		default:
			return KERN_FAILURE;
	}
};

#if __aarch64__
// the slot of a breakpoint register or a watchpoint register in dtape_hw_breakpoint_t arrays
#define DTAPE_ARM_BREAKPOINT_SLOT(i) (i)
#define DTAPE_ARM_WATCHPOINT_SLOT(i) (DTAPE_ARM_DEBUG_REGISTERS + (i))

_Static_assert(DTAPE_HW_BREAKPOINT_COUNT == 2 * DTAPE_ARM_DEBUG_REGISTERS, "a slot per breakpoint and watchpoint register");

// What the host can arm of a state that XNU accepts. Hardware breakpoints are for A64 instructions (BAS 0b1111) and
// the watched bytes of a watchpoint are one run of the bytes of a doubleword (DBGWVR is the doubleword's address),
// which is what a perf breakpoint event expresses. Anything else fails loudly instead of being armed differently.
static kern_return_t dtape_arm_debug_state_to_slots(const dtape_arm64_debug_state_t* state, dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT]) {
	memset(slots, 0, sizeof(*slots) * DTAPE_HW_BREAKPOINT_COUNT);

	for (size_t i = 0; i < DTAPE_ARM_DEBUG_REGISTERS; ++i) {
		uint64_t bcr = state->bcr[i];
		uint64_t wcr = state->wcr[i];

		if (bcr & DTAPE_ARM_DBG_CR_ENABLE) {
			if ((bcr & DTAPE_ARM_DBG_CR_BYTE_ADDRESS_SELECT_MASK) != DTAPE_ARM_DBG_CR_BYTE_ADDRESS_SELECT_MASK) {
				return KERN_NOT_SUPPORTED;
			}
			slots[DTAPE_ARM_BREAKPOINT_SLOT(i)].enabled = true;
			slots[DTAPE_ARM_BREAKPOINT_SLOT(i)].condition = dtape_hw_breakpoint_execute;
			slots[DTAPE_ARM_BREAKPOINT_SLOT(i)].address = state->bvr[i];
			slots[DTAPE_ARM_BREAKPOINT_SLOT(i)].length = 4;
		}

		if (wcr & DTAPE_ARM_DBG_CR_ENABLE) {
			uint64_t bas = (wcr & DTAPE_ARM_DBGWCR_BYTE_ADDRESS_SELECT_MASK) >> 5;
			uint64_t lsc = (wcr & DTAPE_ARM_DBGWCR_ACCESS_CONTROL_MASK) >> 3;
			unsigned offset = bas ? __builtin_ctzll(bas) : 0;
			unsigned length = __builtin_popcountll(bas);

			// an address mask (DBGWCR MASK, bits 28:24: a watched region of 2^MASK bytes), no byte selected, no access
			// selected, a gap in the selected bytes or an address inside the doubleword
			if ((wcr & DTAPE_ARM_DBG_CR_ADDRESS_MASK_MASK) != 0 || bas == 0 || lsc == 0 || (bas >> offset) != ((1ull << length) - 1) || (state->wvr[i] & 7) != 0) {
				return KERN_NOT_SUPPORTED;
			}
			slots[DTAPE_ARM_WATCHPOINT_SLOT(i)].enabled = true;
			slots[DTAPE_ARM_WATCHPOINT_SLOT(i)].condition = (lsc == 1) ? dtape_hw_breakpoint_read : (lsc == 2) ? dtape_hw_breakpoint_write : dtape_hw_breakpoint_read_write;
			slots[DTAPE_ARM_WATCHPOINT_SLOT(i)].address = state->wvr[i] + offset;
			slots[DTAPE_ARM_WATCHPOINT_SLOT(i)].length = length;
		}
	}

	return KERN_SUCCESS;
};

#endif

// XNU's machine_thread_set_state() for ARM_DEBUG_STATE64: validate, mask the registers and keep them with the thread
// (a state with nothing enabled, SS included, is not kept: get then returns zeros). What is enabled is armed on the
// host; when that fails, the previous state stays armed and kept. SS is armed when the thread returns to user code
// (dtape_thread_sigexc_exit()).
// On an x86 host the translation of the arm64 program does all of it, from the state the thread returns to user code
// with; a thread that is running is made to return there once more.
static kern_return_t dtape_thread_set_arm_debug_state64(dtape_thread_t* thread, const dtape_arm64_debug_state_t* state) {
	dtape_arm64_debug_state_t masked;
	bool registers = false;
	bool enabled = false;

	memset(&masked, 0, sizeof(masked));
	masked.mdscr_el1 = state->mdscr_el1 & DTAPE_ARM_MDSCR_SS;
	for (size_t i = 0; i < DTAPE_ARM_DEBUG_REGISTERS; ++i) {
		// no context ID breakpoints and no linked breakpoints or watchpoints
		if ((state->bcr[i] & DTAPE_ARM_DBGBCR_TYPE_MASK) || (state->bcr[i] & DTAPE_ARM_DBG_CR_LINKED_MASK) || (state->wcr[i] & DTAPE_ARM_DBG_CR_LINKED_MASK)) {
			return KERN_PROTECTION_FAILURE;
		}
		if ((state->bcr[i] | state->wcr[i]) & DTAPE_ARM_DBG_CR_ENABLE) {
			registers = true;
		}

		masked.bcr[i] = (state->bcr[i] & (DTAPE_ARM_DBG_CR_BYTE_ADDRESS_SELECT_MASK | DTAPE_ARM_DBG_CR_ENABLE)) | DTAPE_ARM_DBG_CR_MODE_CONTROL_USER;
		masked.bvr[i] = state->bvr[i] & DTAPE_ARM_DBG_VR_ADDRESS_MASK64;
		masked.wcr[i] = (state->wcr[i] & (DTAPE_ARM_DBG_CR_ADDRESS_MASK_MASK | DTAPE_ARM_DBGWCR_BYTE_ADDRESS_SELECT_MASK | DTAPE_ARM_DBGWCR_ACCESS_CONTROL_MASK | DTAPE_ARM_DBG_CR_ENABLE)) | DTAPE_ARM_DBG_CR_MODE_CONTROL_USER;
		masked.wvr[i] = state->wvr[i] & DTAPE_ARM_DBG_VR_ADDRESS_MASK64;
	}

	enabled = registers || masked.mdscr_el1 != 0;
	if (!enabled) {
		memset(&masked, 0, sizeof(masked));
	}

#if __aarch64__
	dtape_arm64_debug_state_t previous;
	dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT];
	kern_return_t kr = dtape_arm_debug_state_to_slots(&masked, slots);
	if (kr != KERN_SUCCESS) {
		return kr;
	}

	// the state is in place before the host arms anything, so that a trap on a slot that has just been armed finds it
	thread_lock(&thread->xnu_thread);
	previous = thread->arm_debug_state;
	thread->arm_debug_state = masked;
	thread_unlock(&thread->xnu_thread);

	kr = dtape_thread_arm_hw_breakpoints(thread, slots);
	if (kr != KERN_SUCCESS) {
		thread_lock(&thread->xnu_thread);
		thread->arm_debug_state = previous;
		thread_unlock(&thread->xnu_thread);
	}
	return kr;
#else
	thread_lock(&thread->xnu_thread);
	const bool was_armed = dtape_arm_debug_registers_enabled(&thread->arm_debug_state);
	thread->arm_debug_state = masked;
	thread_unlock(&thread->xnu_thread);

	// A thread stopped for an exception or suspended reads the state when it goes on: it copies the registers out
	// (dtape_thread_save_state_to_user()) only after it has cleared processing_signal, or seen a suspend_count of zero,
	// and the lock below orders the registers before both reads here. Any other thread, the caller itself included, goes
	// through its signal handler for it (see thread_hold(); without a suspension it returns at once). When it has just
	// copied the state out, the signal waits until that handler has returned.
	if (registers || was_armed) {
		libsimple_lock_lock(&thread->suspension_gate);
		bool suspended = thread->xnu_thread.suspend_count > 0;
		libsimple_lock_unlock(&thread->suspension_gate);
		if (!suspended && !thread->processing_signal) {
			dtape_hooks->thread_send_signal(thread->context, LINUX_SIGRTMIN);
		}
	}
	return KERN_SUCCESS;
#endif
};

// A hardware breakpoint or watchpoint of the thread triggered: sets the codes of the Mach exception for it as XNU's
// sleh.c handle_breakpoint() and handle_watchpoint() do. An arm64 host reports the address of the slot, for a watchpoint
// its first watched byte and not the exact address of the access; the translation on an x86 host reports the first
// watched byte that is accessed. Returns false when no enabled register matches (e.g. the debugger disarmed it after the
// signal was queued).
static bool dtape_thread_arm_debug_hit_codes(dtape_thread_t* thread, uint64_t address, mach_exception_data_type_t* codes) {
	dtape_arm64_debug_state_t snapshot;
	const dtape_arm64_debug_state_t* state = &snapshot;

	thread_lock(&thread->xnu_thread);
	snapshot = thread->arm_debug_state;
	thread_unlock(&thread->xnu_thread);

	for (size_t i = 0; i < DTAPE_ARM_DEBUG_REGISTERS; ++i) {
		if ((state->bcr[i] & DTAPE_ARM_DBG_CR_ENABLE) && state->bvr[i] == address) {
			codes[0] = EXC_ARM_BREAKPOINT;
			codes[1] = address;
			return true;
		}
	}

	for (size_t i = 0; i < DTAPE_ARM_DEBUG_REGISTERS; ++i) {
		uint64_t bas = (state->wcr[i] & DTAPE_ARM_DBGWCR_BYTE_ADDRESS_SELECT_MASK) >> 5;
		if (!(state->wcr[i] & DTAPE_ARM_DBG_CR_ENABLE) || bas == 0) {
			continue;
		}
		uint64_t mask = (state->wcr[i] & DTAPE_ARM_DBG_CR_ADDRESS_MASK_MASK) >> 24;
		uint64_t offset = address - state->wvr[i];
		// the selected bytes from the address on, or the region of 2^MASK bytes around it
		if (mask >= 3 ? ((address ^ state->wvr[i]) >> mask) == 0 : offset < 8 && ((bas >> offset) & 1)) {
			codes[0] = EXC_ARM_DA_DEBUG;
			codes[1] = address;
			return true;
		}
	}

	return false;
};

#if __aarch64__

// A trap at a step target armed by dtape_thread_arm_step(): the step is done, so SS clears and the targets are
// forgotten, as XNU's handle_sw_step_debug() (osfmk/arm64/sleh.c) does before it reports EXC_BREAKPOINT {1, 0}.
static bool dtape_thread_arm_step_hit(dtape_thread_t* thread, uint64_t address) {
	bool hit = false;

	thread_lock(&thread->xnu_thread);
	for (unsigned i = 0; i < thread->step_target_count; ++i) {
		hit = hit || thread->step_targets[i] == address;
	}
	if (hit) {
		thread->arm_debug_state.mdscr_el1 &= ~DTAPE_ARM_MDSCR_SS;
		thread->step_target_count = 0;
	}
	thread_unlock(&thread->xnu_thread);

	return hit;
};

// Arms the debugger's breakpoints and watchpoints and, with_step, execute breakpoints on the step targets in breakpoint
// registers the debugger leaves free.
static kern_return_t dtape_thread_arm_debug_slots(dtape_thread_t* thread, bool with_step) {
	dtape_arm64_debug_state_t snapshot;
	uint64_t targets[2];
	unsigned count;
	dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT];

	thread_lock(&thread->xnu_thread);
	snapshot = thread->arm_debug_state;
	count = with_step ? thread->step_target_count : 0;
	memcpy(targets, thread->step_targets, sizeof(targets));
	thread_unlock(&thread->xnu_thread);

	kern_return_t kr = dtape_arm_debug_state_to_slots(&snapshot, slots);
	if (kr != KERN_SUCCESS) {
		return kr;
	}
	unsigned armed = 0;
	for (size_t i = 0; i < DTAPE_ARM_DEBUG_REGISTERS && armed < count; ++i) {
		if (!slots[DTAPE_ARM_BREAKPOINT_SLOT(i)].enabled) {
			slots[DTAPE_ARM_BREAKPOINT_SLOT(i)] = (dtape_hw_breakpoint_t) {
				.enabled = true, .condition = dtape_hw_breakpoint_execute, .address = targets[armed++], .length = 4,
			};
		}
	}
	if (armed < count) {
		return KERN_NO_SPACE;
	}
	return dtape_thread_arm_hw_breakpoints(thread, slots);
};

// The thread returns to user code at `state`: with SS set, arm execute breakpoints on every address the instruction
// at its pc can go to (on pc itself for a branch to itself that is taken: it fires at once, which is what running it
// would report). Without a state (the handler uploaded none: an S2C interrupt) the remembered targets are re-armed.
// When arming fails, SS stays set and nothing is remembered, so no step is reported that did not happen (debugserver
// logs the step that never stops).
static void dtape_thread_arm_step(dtape_thread_t* thread, const dtape_arm64_thread_state_t* state) {
	uint64_t x[31];
	uint64_t targets[2];
	uint32_t insn;
	bool step;
	unsigned remembered;

	thread_lock(&thread->xnu_thread);
	step = (thread->arm_debug_state.mdscr_el1 & DTAPE_ARM_MDSCR_SS) != 0;
	if (state != NULL || !step) {
		thread->step_target_count = 0;
	}
	remembered = thread->step_target_count;
	thread_unlock(&thread->xnu_thread);
	if (!step) {
		return;
	}

	if (state == NULL) {
		if (remembered == 0) {
			dtape_log_error("%llu: single step: no thread state and no step in progress", thread->xnu_thread.thread_id);
			return;
		}
	} else if (copyin(state->pc, &insn, sizeof(insn)) != 0) {
		dtape_log_error("%llu: single step: the instruction at %#llx cannot be read", thread->xnu_thread.thread_id, (unsigned long long) state->pc);
		return;
	} else {
		memcpy(x, state->x, sizeof(state->x));
		x[29] = state->fp;
		x[30] = state->lr;
		int count = dtape_arm64_step_targets(insn, state->pc, x, state->lr, state->cpsr, targets);

		thread_lock(&thread->xnu_thread);
		memcpy(thread->step_targets, targets, sizeof(targets));
		thread->step_target_count = count;
		thread_unlock(&thread->xnu_thread);
	}

	kern_return_t kr = dtape_thread_arm_debug_slots(thread, true);
	thread_lock(&thread->xnu_thread);
	if (kr == KERN_SUCCESS) {
		thread->step_armed = true;
	} else {
		thread->step_target_count = 0;
	}
	thread_unlock(&thread->xnu_thread);
	if (kr != KERN_SUCCESS) {
		dtape_log_error("%llu: single step: the step breakpoints could not be armed: %d", thread->xnu_thread.thread_id, kr);
	}
};
#endif

#if __x86_64__ || __i386__
//
// x86 debug registers
//
// A debugger arms hardware watchpoints and breakpoints by setting a thread's debug state (dr0..dr3 hold the addresses,
// dr7 enables them and gives each one's condition and length) and learns which one hit from dr6. A program on Linux
// cannot reach the debug registers, so each enabled slot becomes a perf hardware breakpoint event on the thread
// (darlingserver's thread_set_hw_breakpoints hook). The event's synchronous SIGTRAP comes back here as a debug trap
// (dtape_thread_process_signal()), which sets dr6 and raises EXC_BREAKPOINT as XNU's user_trap() does for T_DEBUG.

#define DR7_LOCAL_ENABLE(slot) (1ull << (2 * (slot)))
#define DR7_GLOBAL_ENABLES 0xaaull
#define DR7_CONDITION(dr7, slot) (((dr7) >> (16 + 4 * (slot))) & 0x3)
#define DR7_LENGTH(dr7, slot) (((dr7) >> (18 + 4 * (slot))) & 0x3)
// dr7's reserved bits as XNU fixes them (Intel SDM vol. 3, 18.2.4): bit 10 set; 11, 12, 14 and 15 clear
#define DR7_RESERVED_SET (1ull << 10)
#define DR7_RESERVED_CLEAR ((1ull << 11) | (1ull << 12) | (1ull << 14) | (1ull << 15))
// dr6 after a debug exception (Intel SDM vol. 3, 18.2.3): the reserved bits 4-11 and 16-31 read as 1 and bit 12 as
// 0, plus B0..B3 for the breakpoints whose condition was met, or BS for a single step
#define DR6_RESERVED_ONES 0xffff0ff0ull
#define DR6_SINGLE_STEP (1ull << 14)

bool dtape_debug_state_validate(uint64_t dr[8], bool is64) {
	// XNU checks the low 32 bits of dr7 (dr7d_is_valid() in osfmk/i386/pcb.c), and clears its high bits for a 64-bit
	// state
	uint64_t dr7 = dr[7] & 0xffffffffull;

	for (int slot = 0; slot < DTAPE_HW_BREAKPOINT_COUNT; slot++) {
		// I/O breakpoints (R/W 10): refused whether enabled or not, as macOS 10.14.4 and 26.7.3 refuse them
		if (DR7_CONDITION(dr7, slot) == 2) {
			return false;
		}
		// an instruction breakpoint must have length bits 00
		if (DR7_CONDITION(dr7, slot) == 0 && DR7_LENGTH(dr7, slot) != 0) {
			return false;
		}
	}

	// no global enables
	if (dr7 & DR7_GLOBAL_ENABLES) {
		return false;
	}

	// no enabled address beyond user space (debug_state_is_valid64())
	if (is64) {
		for (int slot = 0; slot < DTAPE_HW_BREAKPOINT_COUNT; slot++) {
			if ((dr7 & DR7_LOCAL_ENABLE(slot)) && dr[slot] >= VM_MAX_PAGE_ADDRESS) {
				return false;
			}
		}
	} else {
		for (int slot = 0; slot < 8; slot++) {
			dr[slot] &= 0xffffffffull;
		}
	}

	dr[7] = (dr7 | DR7_RESERVED_SET) & ~DR7_RESERVED_CLEAR;
	dr[4] = 0;
	dr[5] = 0;
	return true;
};

static void debug_state_slots(const uint64_t dr[8], dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT]) {
	// length bits: 00 one byte, 01 two, 11 four, 10 eight
	static const uint8_t lengths[4] = { 1, 2, 8, 4 };

	for (int slot = 0; slot < DTAPE_HW_BREAKPOINT_COUNT; slot++) {
		slots[slot].enabled = (dr[7] & DR7_LOCAL_ENABLE(slot)) != 0;
		slots[slot].condition = (dtape_hw_breakpoint_condition_t) DR7_CONDITION(dr[7], slot);
		slots[slot].length = (slots[slot].condition == dtape_hw_breakpoint_execute) ? 1 : lengths[DR7_LENGTH(dr[7], slot)];
		slots[slot].address = dr[slot];
	}
};

kern_return_t dtape_thread_set_debug_state(dtape_thread_t* thread, const uint64_t dr[8]) {
	dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT];
	debug_state_slots(dr, slots);

	kern_return_t kr = dtape_thread_arm_hw_breakpoints(thread, slots);
	if (kr != KERN_SUCCESS) {
		return kr;
	}

	memcpy(thread->debug_state, dr, sizeof(thread->debug_state));
	thread->debug_state_set = true;
	return KERN_SUCCESS;
};

void dtape_thread_inherit_debug_state(dtape_thread_t* thread) {
	dtape_task_t* task = dtape_task_for_thread(thread);
	uint64_t dr[8];
	bool set;

	libsimple_lock_lock(&task->debug_state_lock);
	set = task->debug_state_set;
	memcpy(dr, task->debug_state, sizeof(dr));
	libsimple_lock_unlock(&task->debug_state_lock);

	if (set) {
		kern_return_t kr = dtape_thread_set_debug_state(thread, dr);
		if (kr != KERN_SUCCESS) {
			dtape_log_error("%llu: the task-wide debug state could not be armed on a new thread: %d", thread->xnu_thread.thread_id, kr);
		}
	}
};

// A debug trap of a thread with a debug state sets dr6, as XNU sets it from the processor's: si_addr of a
// breakpoint event's SIGTRAP is the event's address, which names the slots that hit.
static void debug_trap_set_dr6(dtape_thread_t* thread, int code, uintptr_t signal_address) {
	if (!thread->debug_state_set) {
		return;
	}

	uint64_t dr6 = DR6_RESERVED_ONES;
	if (code == LINUX_TRAP_TRACE) {
		dr6 |= DR6_SINGLE_STEP;
	} else {
		dtape_hw_breakpoint_t slots[DTAPE_HW_BREAKPOINT_COUNT];
		debug_state_slots(thread->debug_state, slots);
		for (int slot = 0; slot < DTAPE_HW_BREAKPOINT_COUNT; slot++) {
			uint64_t address = slots[slot].address;
			if (slots[slot].condition != dtape_hw_breakpoint_execute) {
				address &= ~(uint64_t)(slots[slot].length - 1);
			}
			if (slots[slot].enabled && address == signal_address) {
				dr6 |= 1ull << slot;
			}
		}
	}
	thread->debug_state[6] = dr6;
};
#else
void dtape_thread_inherit_debug_state(dtape_thread_t* thread) {
	// the x86 debug state exists only on an Intel host
	(void) thread;
};
#endif

// delivers a signal to the task's exception handler as EXC_SOFTWARE and waits for the reply; the task counts as stopped
// meanwhile, which wait4(2) of its debugger reports (see dtape_task_take_sigexc_stop())
static void signal_exception(dtape_thread_t* thread, dtape_task_t* task, mach_exception_data_type_t* codes) {
	int signal = (int)codes[1];

	dtape_task_sigexc_stop_begin(task, signal);
	bool taken = bsd_exception(EXC_SOFTWARE, codes, 2) == KERN_SUCCESS;

	// without a handler that takes it, the thread goes on with the signal and wait4(2) can still report the stop, as on
	// macOS 26.7.3. The SIGSTOP of an attach stops nothing there;
	// one sent with kill() cannot be told from it
	if (!taken && signal != SIGSTOP) {
		dtape_hooks->thread_set_pending_signal(thread->context, signal);
	}
	dtape_task_sigexc_stop_end(task, !taken);
};

void dtape_thread_process_signal(dtape_thread_t* thread, int bsd_signal_number, int linux_signal_number, int code, uintptr_t signal_address) {
	mach_exception_data_type_t codes[EXCEPTION_CODE_MAX] = { 0, 0 };
	dtape_task_t* task = dtape_task_for_thread(thread);

	// the thread's user state has been captured and it parks before it returns to user code if it is suspended
	// (dtape_thread_wait_while_user_suspended()), so thread_wait() need not wait for it; see there
	dtape_mutex_lock(&thread->suspension_mutex);
	thread->processing_signal = true;
	dtape_mutex_unlock(&thread->suspension_mutex);
	dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);

	if (code == LINUX_SI_USER) {
		if (task->has_sigexc) {
			codes[0] = EXC_SOFT_SIGNAL;
			codes[1] = bsd_signal_number;
			signal_exception(thread, task, codes);
		} else {
			dtape_hooks->thread_set_pending_signal(thread->context, bsd_signal_number);
		}

		goto out;
	}

	const bool arm = task->architecture == dserver_rpc_architecture_arm64;
	int mach_exception = 0;
	switch (linux_signal_number) {
		// as in XNU's page fault handling, the code is the reason the access failed and the subcode its address;
		// ux_exception() then gives SIGSEGV for KERN_INVALID_ADDRESS and SIGBUS for the others, as macOS does
		case LINUX_SIGSEGV:
			mach_exception = EXC_BAD_ACCESS;
			if (code == LINUX_SEGV_ACCERR || code == LINUX_SEGV_PKUERR) {
				codes[0] = KERN_PROTECTION_FAILURE;
			} else {
				codes[0] = KERN_INVALID_ADDRESS;
			}
			codes[1] = signal_address;
			break;
		case LINUX_SIGBUS:
			mach_exception = EXC_BAD_ACCESS;
			if (code == LINUX_BUS_ADRERR || code == LINUX_BUS_OBJERR) {
				// e.g. a file mapping accessed past the end of the file
				codes[0] = KERN_MEMORY_ERROR;
				codes[1] = signal_address;
			} else {
				codes[0] = arm ? EXC_ARM_DA_ALIGN : EXC_I386_ALIGNFLT;
			}
			break;
		case LINUX_SIGILL:
			mach_exception = EXC_BAD_INSTRUCTION;
			codes[0] = arm ? EXC_ARM_UNDEFINED : EXC_I386_INVOP;
			break;
		case LINUX_SIGFPE:
			mach_exception = EXC_ARITHMETIC;
			codes[0] = code;
			break;
		case LINUX_SIGTRAP:
			mach_exception = EXC_BREAKPOINT;
			if (!arm) {
				codes[0] = (code == LINUX_SI_KERNEL) ? EXC_I386_BPT : EXC_I386_SGL;
#if __x86_64__ || __i386__
				// a single step, or a hardware breakpoint (a perf event's or, from ptrace, the kernel's): the subcode
				// stays 0 and dr6 says which, as macOS reports a watchpoint hit (EXC_I386_SGL, subcode 0)
				if (code == LINUX_TRAP_TRACE || code == LINUX_TRAP_HWBKPT || code == LINUX_TRAP_PERF) {
					debug_trap_set_dr6(thread, code, signal_address);
				}
#endif
				break;
			}
			codes[0] = EXC_ARM_BREAKPOINT;
			// a BRK has its address as the subcode; a debugger takes {1, 0} for a single step
			if (code == LINUX_TRAP_BRKPT) {
				codes[1] = signal_address;
				break;
			}
#if __aarch64__
			// a single step's breakpoint (codes {1, 0}), or a hardware breakpoint or watchpoint armed through
			// ARM_DEBUG_STATE64; the host reports its address
			if (code == LINUX_TRAP_PERF && dtape_thread_arm_step_hit(thread, signal_address)) {
				codes[1] = 0;
			} else if (code == LINUX_TRAP_PERF && !dtape_thread_arm_debug_hit_codes(thread, signal_address, codes)) {
				dtape_log_warning("dropping a hardware breakpoint trap at %#lx that no enabled breakpoint or watchpoint claims", (unsigned long) signal_address);
				goto out;
			}
#else
			// the translation's step is done: SS clears (see dtape_thread_arm_step_hit())
			if (code == LINUX_TRAP_TRACE) {
				thread_lock(&thread->xnu_thread);
				thread->arm_debug_state.mdscr_el1 &= ~DTAPE_ARM_MDSCR_SS;
				thread_unlock(&thread->xnu_thread);
			} else if (code == LINUX_TRAP_HWBKPT && !dtape_thread_arm_debug_hit_codes(thread, signal_address, codes)) {
				// disarmed since the translation read the registers
				goto out;
			}
#endif
			break;
		/*
		case LINUX_SIGSYS:
			mach_exception = EXC_SOFTWARE;
			if (codes[0] == 0)
				codes[0] = EXC_UNIX_BAD_SYSCALL;
		case LINUX_SIGPIPE:
			mach_exception = EXC_SOFTWARE;
			if (codes[0] == 0)
				codes[0] = EXC_UNIX_BAD_PIPE;
		case LINUX_SIGABRT:
			mach_exception = EXC_SOFTWARE;
			if (codes[0] == 0)
				codes[0] = EXC_UNIX_ABORT;
		*/
		default:
			if (task->has_sigexc) {
				if (codes[0] == 0)
					codes[0] = EXC_SOFT_SIGNAL;
				codes[1] = bsd_signal_number;
				signal_exception(thread, task, codes);
			} else {
				dtape_hooks->thread_set_pending_signal(thread->context, bsd_signal_number);
			}
			goto out;
	}

	dtape_log_debug("calling exception_triage_thread(%d, [%lld, %lld])", mach_exception, codes[0], codes[1]);

	exception_triage_thread(mach_exception, codes, EXCEPTION_CODE_MAX, &thread->xnu_thread);

	dtape_log_debug("exception_triage_thread returned");

out:
	dtape_mutex_lock(&thread->suspension_mutex);
	thread->processing_signal = false;
	dtape_mutex_unlock(&thread->suspension_mutex);
};

extern int ux_exception(int exception, mach_exception_code_t code, mach_exception_subcode_t subcode);

kern_return_t handle_ux_exception(thread_t xthread, int exception, mach_exception_code_t code, mach_exception_subcode_t subcode) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);

	// translate exception and code to signal type
	int ux_signal = ux_exception(exception, code, subcode);

	if (thread->processing_signal) {
		dtape_hooks->thread_set_pending_signal(thread->context, ux_signal);
	} else {
		// an exception message sent to the kernel's (ux) handler for a thread that is
		// not in signal processing. The signal is not introduced into the thread (not
		// implemented); the exception is dropped with a warning, as for an exception with no handler.
		dtape_log_warning("handle_ux_exception: dropping signal %d (exception %d) for a thread outside signal processing", ux_signal, exception);
	}

	return KERN_SUCCESS;
};

void dtape_thread_wait_while_user_suspended(dtape_thread_t* thread) {
	if (&thread->xnu_thread != current_thread()) {
		panic("Cannot wait with non-current thread");
	}

	// TODO: we need to somehow detect when the thread has a signal pending.
	//
	//       we can check `/proc/<pid>/task/<tid>/status` and look at `SigPnd`,
	//       but this would require us checking periodically (i.e. polling).
	//       not terrible, but not ideal. additionally, we wouldn't do this for ALL threads,
	//       only threads currently blocked here, so it's not so bad.
	//
	//       we could also use SA_NODEFER and immediately have the process notify us.
	//       this requires a lot more work to implement properly, however.
	//       but, it does mean that we avoid polling.
	//
	//       another possible approach is to take advantage of a strange epoll and signalfd interaction described here: https://stackoverflow.com/a/29751604/6620880
	//       essentially, we send a thread our epoll descriptor along with some data (for us to identify the new context) and have it register a signalfd for itself.
	//       when the thread receives a signal, our epoll context will be notified.
	//       unfortunately, this has downsides either way it's done:
	//         1. we can register the signalfd at the start of each thread, which saves us the delay of doing it on every signal,
	//            but this means each thread will use yet another descriptor (in addition to their individual RPC sockets).
	//         2. we can register the signalfd only when we receive a signal, since we only need to check for pending signals during sigprocess,
	//            but this means signal processing incurs an additional delay.

	for (;;) {
		libsimple_lock_lock(&thread->suspension_gate);
		bool park = thread->xnu_thread.suspend_count > 0 && !thread->suspension_dying;
		libsimple_lock_unlock(&thread->suspension_gate);
		if (!park) {
			break;
		}

		dtape_log_debug("sigexc: going to sleep");

		dtape_mutex_lock(&thread->suspension_mutex);
		thread->waiting_suspended = true;
		dtape_mutex_unlock(&thread->suspension_mutex);
		dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);

		// a release or the thread's death between a check and our suspension would find nothing to resume.
		// both take the gate, which is held from the final check until we are suspended (the server unlocks it then)
		libsimple_lock_lock(&thread->suspension_gate);
		park = thread->xnu_thread.suspend_count > 0 && !thread->suspension_dying;
		if (park) {
			thread->parked_suspended = true;
			thread->xnu_thread.wait_result = THREAD_WAITING;
			dtape_hooks->thread_suspend(thread->context, NULL, NULL, &thread->suspension_gate);
			libsimple_lock_lock(&thread->suspension_gate);
			thread->parked_suspended = false;
		}
		bool dying = thread->suspension_dying;
		libsimple_lock_unlock(&thread->suspension_gate);

		dtape_log_debug("sigexc: woken up");

		dtape_mutex_lock(&thread->suspension_mutex);
		thread->waiting_suspended = false;
		dtape_mutex_unlock(&thread->suspension_mutex);
		dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);

		if (!park || dying) {
			break;
		}
	}
};

void dtape_thread_retain(dtape_thread_t* thread) {
	thread_reference(&thread->xnu_thread);
};

void dtape_thread_release(dtape_thread_t* thread) {
	thread_deallocate(&thread->xnu_thread);
};

// thread locked
//
// A wait that ends before its timer fires must cancel the timer. Otherwise the timer stays armed, fires later during an
// unrelated wait of the same thread, and ends that one with THREAD_TIMED_OUT: an untimed receive returns
// MACH_RCV_TIMED_OUT, and the server's own untimed semaphore waits (e.g. for an S2C reply) don't expect a timeout at all.
static void dtape_thread_cancel_wait_timer_locked(thread_t xthread) {
	if (xthread->wait_timer_is_set) {
		if (timer_call_cancel(&xthread->wait_timer)) {
			xthread->wait_timer_active--;
		}
		xthread->wait_timer_is_set = FALSE;
	}
};

void dtape_thread_sigexc_enter(dtape_thread_t* thread, bool transparent) {
	thread_lock(&thread->xnu_thread);
	// a wait that has already been ended by a wakeup keeps its result, as XNU's clear_wait() leaves a thread that is
	// no longer waiting alone. the waker may already have completed the operation for this thread (e.g. handed a
	// receive its message); reporting the wait as interrupted would lose that (the caller would receive again and
	// wait for a reply that has already been taken off the queue).
	// the call still has to return for the signal to be handled, so interrupt the next wait it starts instead
	// (as before, one wait is interrupted per signal). a transparent interrupt (one of Darling's own: a thread
	// suspension or a server-to-client call) has no handler of the application to run, so it doesn't need that.
	// an uninterruptible wait goes on as well, as in XNU: its caller relies on the event or the timeout it waits for.
	if (thread->wakeup_pending || (thread->xnu_thread.state & TH_UNINT)) {
		if (!transparent) {
			thread->interrupt_deferred = true;
		}
	} else {
		// the call has to return for the signal handler to talk to us, but in XNU, a thread suspension or a
		// server-to-client call doesn't end a wait; see semaphore_wait_continue(). (TH_WAIT doesn't tell whether the
		// call is waiting: it was cleared when the thread started running this interrupt_enter.)
		thread->wait_restart = transparent && thread->xnu_thread.wait_result == THREAD_WAITING;
		// with TH_WAIT cleared, clear_wait_internal() only takes the thread off its wait queue (thread_unblock() isn't
		// called), so cancel the timer of a timed wait here
		dtape_thread_cancel_wait_timer_locked(&thread->xnu_thread);
		thread->xnu_thread.state &= ~TH_WAIT;
		thread->xnu_thread.wait_result = THREAD_INTERRUPTED;
		clear_wait_internal(&thread->xnu_thread, THREAD_INTERRUPTED);
	}
	thread_unlock(&thread->xnu_thread);
};

void dtape_thread_sigexc_enter2(dtape_thread_t* thread) {
	dtape_thread_user_state_t* new_user_state = malloc(sizeof(dtape_thread_user_state_t));
	if (!new_user_state) {
		panic("ran out of memory");
	}

	memset(new_user_state, 0, sizeof(*new_user_state));

	thread_lock(&thread->xnu_thread);
	// the interrupted call is done; waits in the signal handler's own calls are not interrupted
	thread->interrupt_deferred = false;
	thread->wait_restart = false;
	LIST_INSERT_HEAD(&thread->user_states, new_user_state, link);
#if __aarch64__
	bool step_armed = thread->step_armed;
	thread->step_armed = false;
#endif
	thread_unlock(&thread->xnu_thread);

#if __aarch64__
	// no step breakpoint inside the handler; the targets stay remembered for the trap being handled
	kern_return_t kr = step_armed ? dtape_thread_arm_debug_slots(thread, false) : KERN_SUCCESS;
	if (kr != KERN_SUCCESS) {
		dtape_log_error("%llu: the single step breakpoints could not be disarmed: %d", thread->xnu_thread.thread_id, kr);
	}
#endif
};

void dtape_thread_sigexc_exit(dtape_thread_t* thread) {
	dtape_thread_user_state_t* user_state = NULL;
	bool to_user_code = false;

	thread_lock(&thread->xnu_thread);
	user_state = LIST_FIRST(&thread->user_states);
	// the list head may be the embedded default state (installed at thread creation, part of this allocation):
	// it must not be freed, and an exit without a matching enter2 has nothing allocated to pop
	if (user_state != NULL && user_state != &thread->default_state) {
		LIST_REMOVE(user_state, link);
		to_user_code = LIST_FIRST(&thread->user_states) == &thread->default_state;
	} else {
		user_state = NULL;
	}
	thread_unlock(&thread->xnu_thread);

#if __aarch64__
	// the handler resumes the thread with this state (not a handler it interrupted)
	if (to_user_code && dtape_task_for_thread(thread)->architecture == dserver_rpc_architecture_arm64) {
		dtape_thread_arm_step(thread, user_state->has_thread_state ? &user_state->arm_thread_state : NULL);
	}
#else
	(void) to_user_code;
#endif
	free(user_state);
};

void dtape_thread_dying(dtape_thread_t* thread) {
	// a thread that has not parked yet sees this and doesn't (see dtape_thread_wait_while_user_suspended());
	// one that has is resumed by the caller
	libsimple_lock_lock(&thread->suspension_gate);
	// published with a release store: thread_wait() reads the flag without the gate
	__atomic_store_n(&thread->suspension_dying, true, __ATOMIC_RELEASE);
	thread_lock(&thread->xnu_thread);
	// see dtape_thread_sigexc_enter()
	if (thread->wakeup_pending || (thread->xnu_thread.state & TH_UNINT)) {
		thread->interrupt_deferred = true;
	} else {
		dtape_thread_cancel_wait_timer_locked(&thread->xnu_thread);
		thread->xnu_thread.state &= ~TH_WAIT;
		thread->xnu_thread.state |= TH_TERMINATE;
		thread->xnu_thread.wait_result = THREAD_INTERRUPTED;
		clear_wait_internal(&thread->xnu_thread, THREAD_INTERRUPTED);
	}
	thread_unlock(&thread->xnu_thread);
	libsimple_lock_unlock(&thread->suspension_gate);

	// wake a thread waiting in thread_wait() for this one to park: a thread that is dying never will. taking the
	// mutex orders this after a waiter's check of the flag (the waiter holds the mutex until it waits).
	dtape_mutex_lock(&thread->suspension_mutex);
	dtape_mutex_unlock(&thread->suspension_mutex);
	dtape_condvar_signal(&thread->suspension_condvar, SIZE_MAX);
};

thread_t current_thread(void) {
	dtape_thread_t* thread = dtape_hooks->current_thread();
	return thread ? &thread->xnu_thread : NULL;
};

thread_urgency_t thread_get_urgency(thread_t thread, uint64_t* period, uint64_t* deadline) {
	thread_urgency_t urgency = THREAD_URGENCY_NONE;
	if (thread && !(thread->state & TH_IDLE)) {
		urgency = thread->sched_mode == TH_MODE_REALTIME ? THREAD_URGENCY_REAL_TIME : THREAD_URGENCY_NORMAL;
	}
	if (period) {
		*period = urgency == THREAD_URGENCY_REAL_TIME ? thread->realtime.period : 0;
	}
	if (deadline) {
		*deadline = urgency == THREAD_URGENCY_REAL_TIME ? thread->realtime.deadline : 0;
	}
	return urgency;
}

// Like XNU's Intel machine hook, there is no hardware performance
// controller to notify here. Membership and ownership are tracked by XNU.
void machine_work_interval_notify(thread_t thread, struct kern_work_interval_args* args) {
	(void)thread;
	(void)args;
}

void (thread_reference)(thread_t thread) {
	os_ref_retain(&thread->ref_count);
};

void thread_deallocate(thread_t xthread) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	if (os_ref_release(&xthread->ref_count) > 0) {
		return;
	}
	dtape_thread_destroy(thread);
};

void thread_deallocate_safe(thread_t thread) {
	return thread_deallocate(thread);
};

static void thread_continuation_callback(void* context) {
	dtape_thread_t* thread = context;
	thread_continue_t continuation;
	void* parameter;
	wait_result_t wait_result;

	thread_lock(&thread->xnu_thread);
	continuation = thread->xnu_thread.continuation;
	thread->xnu_thread.continuation = NULL;

	parameter = thread->xnu_thread.parameter;
	thread->xnu_thread.parameter = NULL;

	wait_result = thread->xnu_thread.wait_result;

	if (wait_result == THREAD_WAITING) {
		// resumed although nobody ended the wait (see thread_block_parameter()); keep waiting
		thread->xnu_thread.state |= TH_WAIT;
		thread_unlock(&thread->xnu_thread);
		thread_block_parameter(continuation, parameter);
		__builtin_unreachable();
	}

	thread->wakeup_pending = false;
	thread_unlock(&thread->xnu_thread);

	continuation(parameter, wait_result);

	thread_terminate_self();
};

wait_result_t thread_block_parameter(thread_continue_t continuation, void* parameter) {
	dtape_thread_t* thread = dtape_hooks->current_thread();
	wait_result_t wait_result;

again:
	thread_lock(&thread->xnu_thread);

	thread->xnu_thread.continuation = continuation;
	thread->xnu_thread.parameter = parameter;

	bool waiting = thread->xnu_thread.state & TH_WAIT;

	// a wakeup that arrives after we drop the thread lock but before the
	// microthread is actually suspended would find nothing to resume and be lost.
	// hold the gate until the server has suspended us (it unlocks it for us then);
	// thread_unblock() takes it before resuming us.
	if (waiting) {
		libsimple_lock_lock(&thread->block_suspend_gate);
	}

	thread_unlock(&thread->xnu_thread);

	if (waiting) {
		dtape_hooks->thread_suspend(thread->context, continuation ? thread_continuation_callback : NULL, thread, &thread->block_suspend_gate);
	}

	thread_lock(&thread->xnu_thread);
	wait_result = thread->xnu_thread.wait_result;

	if (waiting && wait_result == THREAD_WAITING) {
		// we were resumed although nobody ended the wait: a wakeup (thread_unblock() resumes the microthread) can be
		// left over from an earlier wait that a signal interrupted, and it resumes whatever wait the thread is in
		// when it runs. we're still on the wait queue, so just keep waiting (the next run clears TH_WAIT again).
		thread->xnu_thread.state |= TH_WAIT;
		thread_unlock(&thread->xnu_thread);
		goto again;
	}

	thread->wakeup_pending = false;
	// dtape_thread_entering() runs without the thread lock and can write back the flags of a wait that ends just then
	thread->xnu_thread.state &= ~(TH_WAIT | TH_UNINT);
	thread_unlock(&thread->xnu_thread);

	if (continuation) {
		// TODO: we should add a thread hook to jump to a continuation without suspending
		continuation(parameter, wait_result);
		__builtin_unreachable();
	}

	return wait_result;
};

wait_result_t thread_block(thread_continue_t continuation) {
	return thread_block_parameter(continuation, NULL);
};

// thread locked
boolean_t thread_unblock(thread_t xthread, wait_result_t wresult) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);

	// wait until a thread that is about to suspend itself has finished doing so
	libsimple_lock_lock(&thread->block_suspend_gate);

	thread->xnu_thread.wait_result = wresult;
	thread->wakeup_pending = true;

	// Cancel any pending wait timer, like XNU's thread_unblock() does.
	dtape_thread_cancel_wait_timer_locked(&thread->xnu_thread);

	// like XNU, the thread is no longer waiting. this matters when the wakeup
	// comes before the thread reaches thread_block(): it must not suspend then.
	thread->xnu_thread.state &= ~(TH_WAIT | TH_UNINT);
	thread->xnu_thread.state |= TH_RUN;

	dtape_hooks->thread_resume(thread->context);

	libsimple_lock_unlock(&thread->block_suspend_gate);
	return TRUE;
};

// thread locked
kern_return_t thread_go(thread_t thread, wait_result_t wresult, waitq_options_t option) {
	return thread_unblock(thread, wresult) ? KERN_SUCCESS : KERN_FAILURE;
};

wait_result_t thread_mark_wait_locked(thread_t thread, wait_interrupt_t interruptible_orig) {
	// the abort handling is adapted from XNU's thread_mark_wait_locked() in osfmk/kern/sched_prim.c
	wait_interrupt_t interruptible = interruptible_orig & TH_OPT_INTMASK;
	boolean_t at_safe_point = (interruptible == THREAD_ABORTSAFE);

	// a new wait begins; any earlier wakeup has been consumed
	dtape_thread_t* dthread = dtape_thread_for_xnu_thread(thread);
	dthread->wakeup_pending = false;

	// a call that a signal arrived for after it had been woken up (see dtape_thread_sigexc_enter()) must not block again
	if (dthread->interrupt_deferred && interruptible != THREAD_UNINT) {
		dthread->interrupt_deferred = false;
		thread->pending_block_hint = kThreadWaitNone;
		return thread->wait_result = THREAD_INTERRUPTED;
	}

	if (interruptible == THREAD_UNINT ||
	    !(thread->sched_flags & TH_SFLAG_ABORT) ||
	    (!at_safe_point && (thread->sched_flags & TH_SFLAG_ABORTSAFELY))) {
		// TH_UNINT keeps clear_wait_internal(THREAD_INTERRUPTED) (e.g. from thread_abort()) from ending the wait
		thread->state = (interruptible == THREAD_UNINT) ? (TH_WAIT | TH_UNINT) : TH_WAIT;
		thread->at_safe_point = at_safe_point;
		thread->wait_result = THREAD_WAITING;
		thread->block_hint = thread->pending_block_hint;
		thread->pending_block_hint = kThreadWaitNone;
		return THREAD_WAITING;
	}

	if (thread->sched_flags & TH_SFLAG_ABORTSAFELY) {
		thread->sched_flags &= ~TH_SFLAG_ABORTED_MASK;
	}
	thread->pending_block_hint = kThreadWaitNone;
	return thread->wait_result = THREAD_INTERRUPTED;
};

kern_return_t thread_terminate(thread_t xthread) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	if (xthread->task != kernel_task && xthread == current_thread()) {
		// a thread of a process ending itself: XNU's call never returns, and the thread runs no more. The Linux thread
		// can only be ended from inside itself, so it waits in this call until its process ends (an interrupt's
		// handling goes on meanwhile, as for any long wait).
		dtape_log_debug("thread_terminate of the calling thread %llu: it waits for its process's end",
			(unsigned long long) xthread->thread_id);
		while (!thread->suspension_dying) {
			assert_wait((event_t) &thread->suspension_dying, THREAD_INTERRUPTIBLE);
			thread_block(THREAD_CONTINUE_NULL);
		}
		return KERN_TERMINATED;
	}
	if (xthread->task != kernel_task) {
		// the hook ends the server's own kernel threads only, and throws for any other
		dtape_log_error("thread_terminate of thread %llu of pid %d: not supported", (unsigned long long) xthread->thread_id,
			dtape_task_for_thread(thread)->saved_pid);
		return KERN_NOT_SUPPORTED;
	}
	dtape_hooks->thread_terminate(thread->context);
	return KERN_SUCCESS;
};

void thread_terminate_self(void) {
	thread_terminate(current_thread());
};

void thread_sched_call(thread_t thread, sched_call_t call) {
	thread->sched_call = call;
};

kern_return_t kernel_thread_create(thread_continue_t continuation, void* parameter, integer_t priority, thread_t* new_thread) {
	dtape_thread_t* thread = dtape_hooks->thread_create_kernel();
	if (!thread) {
		return KERN_FAILURE;
	}

	thread_reference(&thread->xnu_thread);
	*new_thread = &thread->xnu_thread;

	thread->xnu_thread.continuation = continuation;
	thread->xnu_thread.parameter = parameter;
	thread->xnu_thread.state = TH_WAIT | TH_UNINT;

	dtape_hooks->thread_setup(thread->context, thread_continuation_callback, thread);

	return KERN_SUCCESS;
};

void thread_set_thread_name(thread_t xthread, const char* name) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	thread->name = name;
};

__attribute__((noreturn))
void thread_syscall_return(kern_return_t ret) {
	// A blocked receive of a mach_msg_overwrite_trap() call returns here; report
	// deallocated-OOL copyin success so the client can free the sender pages.
	dtape_thread_t* ool_dthread = dtape_thread_for_xnu_thread(current_thread());
	if (ool_dthread != NULL && ool_dthread->ool_copied_in) {
		bool ool_copied_in = ool_dthread->ool_copied_in;
		ool_dthread->ool_copied_in = false;
		if (ool_copied_in && (int)ret >= 0)
			ret |= DSERVER_MACH_MSG_OOL_COPIED_IN;
	}
	dtape_hooks->current_thread_syscall_return(ret);
	__builtin_unreachable();
};

kern_return_t
thread_set_state(
    register thread_t       thread,
    int                     flavor,
    thread_state_t          state,
    mach_msg_type_number_t  state_count)
{
	dtape_thread_t* dthread = dtape_thread_for_xnu_thread(thread);
	dtape_task_t* dtask = dtape_task_for_thread(dthread);
	dtape_thread_user_state_t* user_state = LIST_FIRST(&dthread->user_states);

	if (dtask->architecture == dserver_rpc_architecture_ppc) {
		return dtape_thread_ppc_state_set(user_state, flavor, state, state_count);
	}

#if __x86_64__ || __i386__
	if (dtask->architecture == dserver_rpc_architecture_x86_64 || dtask->architecture == dserver_rpc_architecture_i386) {
		switch (flavor)
		{
			case x86_THREAD_STATE:
			{
				x86_thread_state_t* s = (x86_thread_state_t*) state;

				if (state_count < x86_THREAD_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (s->tsh.flavor == x86_THREAD_STATE32)
				{
					if (dtask->architecture == dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->tsh.count;
					state = (thread_state_t) &s->uts.ts32;
				}
				else if (s->tsh.flavor == x86_THREAD_STATE64)
				{
					if (dtask->architecture != dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->tsh.count;
					state = (thread_state_t) &s->uts.ts64;
				}
				else
					return KERN_INVALID_ARGUMENT;

				flavor = s->tsh.flavor;
				break;
			}
			case x86_FLOAT_STATE:
			{
				x86_float_state_t* s = (x86_float_state_t*) state;

				if (state_count < x86_FLOAT_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (s->fsh.flavor == x86_FLOAT_STATE32)
				{
					if (dtask->architecture == dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->fsh.count;
					state = (thread_state_t) &s->ufs.fs32;
				}
				else if (s->fsh.flavor == x86_FLOAT_STATE64)
				{
					if (dtask->architecture != dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->fsh.count;
					state = (thread_state_t) &s->ufs.fs64;
				}
				else
					return KERN_INVALID_ARGUMENT;

				flavor = s->fsh.flavor;
				break;
			}
			case x86_DEBUG_STATE:
			{
				x86_debug_state_t* s = (x86_debug_state_t*) state;

				if (state_count < x86_DEBUG_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (s->dsh.flavor == x86_DEBUG_STATE32)
				{
					if (dtask->architecture == dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->dsh.count;
					state = (thread_state_t) &s->uds.ds32;
				}
				else if (s->dsh.flavor == x86_DEBUG_STATE64)
				{
					if (dtask->architecture != dserver_rpc_architecture_x86_64)
						return KERN_INVALID_ARGUMENT;

					state_count = s->dsh.count;
					state = (thread_state_t) &s->uds.ds64;
				}
				else
					return KERN_INVALID_ARGUMENT;

				flavor = s->dsh.flavor;
				break;
			}
		}

		switch (flavor)
		{
			case x86_THREAD_STATE32:
			{
				if (state_count < x86_THREAD_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_thread_state32_t* s = (x86_thread_state32_t*) state;

				memcpy(&user_state->thread_state.uts.ts32, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case x86_THREAD_STATE64:
			{
				if (state_count < x86_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_thread_state64_t* s = (x86_thread_state64_t*) state;

				// printf("Saving RIP 0x%lx, FLG 0x%lx\n", s->rip, s->rflags);

				memcpy(&user_state->thread_state.uts.ts64, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case x86_FLOAT_STATE32:
			{
				if (state_count < x86_FLOAT_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_float_state32_t* s = (x86_float_state32_t*) state;

				memcpy(&user_state->float_state.ufs.fs32, s, sizeof(*s));
				return KERN_SUCCESS;
			}

			case x86_FLOAT_STATE64:
			{
				if (state_count < x86_FLOAT_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_float_state64_t* s = (x86_float_state64_t*) state;

				memcpy(&user_state->float_state.ufs.fs64, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case x86_DEBUG_STATE32:
			{
				if (state_count < x86_DEBUG_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_debug_state32_t* s = (x86_debug_state32_t*) state;
				uint64_t dr[8] = { s->dr0, s->dr1, s->dr2, s->dr3, s->dr4, s->dr5, s->dr6, s->dr7 };
				if (!dtape_debug_state_validate(dr, false))
					return KERN_INVALID_ARGUMENT;
				return dtape_thread_set_debug_state(dthread, dr);
			}
			case x86_DEBUG_STATE64:
			{
				if (state_count < x86_DEBUG_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				const x86_debug_state64_t* s = (x86_debug_state64_t*) state;
				uint64_t dr[8] = { s->dr0, s->dr1, s->dr2, s->dr3, s->dr4, s->dr5, s->dr6, s->dr7 };
				if (!dtape_debug_state_validate(dr, true))
					return KERN_INVALID_ARGUMENT;
				return dtape_thread_set_debug_state(dthread, dr);
			}
			default:
				return KERN_INVALID_ARGUMENT;
		}
	}
#endif
#if !(__x86_64__ || __i386__)
	// the x86 guest's registers, kept as passed in by dtape_thread_load_state_from_user()
	if (dtask->architecture == dserver_rpc_architecture_x86_64 || dtask->architecture == dserver_rpc_architecture_i386) {
		return dtape_thread_x86_state_set(user_state, dtask->architecture, flavor, state, state_count);
	}
#endif
	if (dtask->architecture == dserver_rpc_architecture_arm64) {
		switch (flavor)
		{
			case DTAPE_ARM_THREAD_STATE64:
			{
				if (state_count < DTAPE_ARM_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				const dtape_arm64_thread_state_t* s = (dtape_arm64_thread_state_t*) state;

				memcpy(&user_state->arm_thread_state, s, sizeof(*s));
				user_state->has_thread_state = true;
				return KERN_SUCCESS;
			}
			case DTAPE_ARM_NEON_STATE64:
			{
				if (state_count < DTAPE_ARM_NEON_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				const dtape_arm64_float_state_t* s = (dtape_arm64_float_state_t*) state;

				memcpy(&user_state->arm_float_state, s, sizeof(*s));
				return KERN_SUCCESS;
			}
			case DTAPE_ARM_THREAD_STATE:
			{
				// Unified thread state: auto-select 64-bit for ARM64 tasks
				dtape_arm64_thread_state_t* s64 = (dtape_arm64_thread_state_t*) state;
				if (state_count < DTAPE_ARM_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				memcpy(&user_state->arm_thread_state, s64, sizeof(*s64));
				user_state->has_thread_state = true;
				return KERN_SUCCESS;
			}
			case DTAPE_ARM_DEBUG_STATE64:
			{
				if (state_count != DTAPE_ARM_DEBUG_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				return dtape_thread_set_arm_debug_state64(dthread, (const dtape_arm64_debug_state_t*) state);
			}
			default:
				return KERN_INVALID_ARGUMENT;
		}
	}
	return KERN_FAILURE;
}

kern_return_t
thread_get_state_internal(
    register thread_t       thread,
    int                     flavor,
    thread_state_t          state,          /* pointer to OUT array */
    mach_msg_type_number_t  *state_count,   /*IN/OUT*/
    boolean_t               to_user)
{
	dtape_thread_t* dthread = dtape_thread_for_xnu_thread(thread);
	dtape_task_t* dtask = dtape_task_for_thread(dthread);
	dtape_thread_user_state_t* user_state = LIST_FIRST(&dthread->user_states);

	// to_user is used to indicate whether to perform any necessary conversions from kernel to user thread state representations
	// it currently only does something on ARM64 when the authenticated pointers (`ptrauth_calls`) feature is enabled,
	// so i think it's safe to say we can ignore it in Darling (even when we get ARM support)

	if (dtask->architecture == dserver_rpc_architecture_ppc) {
		return dtape_thread_ppc_state_get(user_state, flavor, state, state_count);
	}

#if __x86_64__ || __i386__
	if (dtask->architecture == dserver_rpc_architecture_x86_64 || dtask->architecture == dserver_rpc_architecture_i386) {
		switch (flavor)
		{
			// The following flavors automatically select 32 or 64-bit state
			// based on process type.
			case x86_THREAD_STATE:
			{
				x86_thread_state_t* s = (x86_thread_state_t*) state;

				if (*state_count < x86_THREAD_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
				{
					s->tsh.flavor = flavor = x86_THREAD_STATE64;
					s->tsh.count = x86_THREAD_STATE64_COUNT;
					state = (thread_state_t) &s->uts.ts64;
				}
				else
				{
					s->tsh.flavor = flavor = x86_THREAD_STATE32;
					s->tsh.count = x86_THREAD_STATE32_COUNT;
					state = (thread_state_t) &s->uts.ts32;
				}
				*state_count = x86_THREAD_STATE_COUNT;
				state_count = &s->tsh.count;

				break;
			}
			case x86_FLOAT_STATE:
			{
				x86_float_state_t* s = (x86_float_state_t*) state;

				if (*state_count < x86_FLOAT_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (dtask->architecture == dserver_rpc_architecture_x86_64)
				{
					s->fsh.flavor = flavor = x86_FLOAT_STATE64;
					s->fsh.count = x86_FLOAT_STATE64_COUNT;
					state = (thread_state_t) &s->ufs.fs64;
				}
				else
				{
					s->fsh.flavor = flavor = x86_FLOAT_STATE32;
					s->fsh.count = x86_FLOAT_STATE32_COUNT;
					state = (thread_state_t) &s->ufs.fs32;
				}
				*state_count = x86_FLOAT_STATE_COUNT;
				state_count = &s->fsh.count;
				break;
			}
			case x86_DEBUG_STATE:
			{
				x86_debug_state_t* s = (x86_debug_state_t*) state;

				if (*state_count < x86_DEBUG_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				if (dtask->architecture == dserver_rpc_architecture_x86_64)
				{
					s->dsh.flavor = flavor = x86_DEBUG_STATE64;
					s->dsh.count = x86_DEBUG_STATE64_COUNT;
					state = (thread_state_t) &s->uds.ds64;
				}
				else
				{
					s->dsh.flavor = flavor = x86_DEBUG_STATE32;
					s->dsh.count = x86_DEBUG_STATE32_COUNT;
					state = (thread_state_t) &s->uds.ds32;
				}
				*state_count = x86_DEBUG_STATE_COUNT;
				state_count = &s->dsh.count;
				break;
			}
		}

		switch (flavor)
		{
			case x86_THREAD_STATE32:
			{
				if (*state_count < x86_THREAD_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				x86_thread_state32_t* s = (x86_thread_state32_t*) state;

				*state_count = x86_THREAD_STATE32_COUNT;

				memcpy(s, &user_state->thread_state.uts.ts32, sizeof(*s));

				return KERN_SUCCESS;
			}
			case x86_FLOAT_STATE32:
			{
				if (*state_count < x86_FLOAT_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				x86_float_state32_t* s = (x86_float_state32_t*) state;

				*state_count = x86_FLOAT_STATE32_COUNT;
				memcpy(s, &user_state->float_state.ufs.fs32, sizeof(*s));

				return KERN_SUCCESS;
			}
			case x86_FLOAT_STATE64: // these two are practically identical
			{
				if (*state_count < x86_FLOAT_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				x86_float_state64_t* s = (x86_float_state64_t*) state;

				*state_count = x86_FLOAT_STATE64_COUNT;
				memcpy(s, &user_state->float_state.ufs.fs64, sizeof(*s));

				return KERN_SUCCESS;
			}
			case x86_THREAD_STATE64:
			{
				if (*state_count < x86_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				x86_thread_state64_t* s = (x86_thread_state64_t*) state;
				*state_count = x86_THREAD_STATE64_COUNT;

				memcpy(s, &user_state->thread_state.uts.ts64, sizeof(*s));

				// printf("Returning RIP 0x%x\n", s->rip);

				return KERN_SUCCESS;
			}
			case x86_DEBUG_STATE32:
			{
				if (*state_count < x86_DEBUG_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				// as stored by thread_set_state (zero for a thread that never had a debug state), dr6 as the last debug
				// trap left it
				x86_debug_state32_t* s = (x86_debug_state32_t*) state;
				*state_count = x86_DEBUG_STATE32_COUNT;
				s->dr0 = (uint32_t) dthread->debug_state[0];
				s->dr1 = (uint32_t) dthread->debug_state[1];
				s->dr2 = (uint32_t) dthread->debug_state[2];
				s->dr3 = (uint32_t) dthread->debug_state[3];
				s->dr4 = 0;
				s->dr5 = 0;
				s->dr6 = (uint32_t) dthread->debug_state[6];
				s->dr7 = (uint32_t) dthread->debug_state[7];

				return KERN_SUCCESS;
			}
			case x86_EXCEPTION_STATE:
			{
				x86_exception_state_t* s = (x86_exception_state_t*) state;

				if (*state_count < x86_EXCEPTION_STATE_COUNT)
					return KERN_INVALID_ARGUMENT;

				memset(s, 0, sizeof(*s));
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
				{
					mach_msg_type_number_t count = x86_EXCEPTION_STATE64_COUNT;
					kern_return_t kr = thread_get_state_internal(thread, x86_EXCEPTION_STATE64, (thread_state_t) &s->ues.es64, &count, to_user);
					if (kr != KERN_SUCCESS)
						return kr;

					s->esh.flavor = x86_EXCEPTION_STATE64;
					s->esh.count = x86_EXCEPTION_STATE64_COUNT;
				}
				else
				{
					mach_msg_type_number_t count = x86_EXCEPTION_STATE32_COUNT;
					kern_return_t kr = thread_get_state_internal(thread, x86_EXCEPTION_STATE32, (thread_state_t) &s->ues.es32, &count, to_user);
					if (kr != KERN_SUCCESS)
						return kr;

					s->esh.flavor = x86_EXCEPTION_STATE32;
					s->esh.count = x86_EXCEPTION_STATE32_COUNT;
				}
				*state_count = x86_EXCEPTION_STATE_COUNT;
				return KERN_SUCCESS;
			}
			case x86_EXCEPTION_STATE32:
			{
				if (*state_count < x86_EXCEPTION_STATE32_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture == dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				// as for x86_EXCEPTION_STATE64
				thread_lock(thread);
				dtape_thread_user_state_t* current = LIST_FIRST(&dthread->user_states);
				bool has_exception_state = current->has_exception_state;
				dtape_exception_state_t exception_state = current->exception_state;
				thread_unlock(thread);

				x86_exception_state32_t* s = (x86_exception_state32_t*) state;
				*state_count = x86_EXCEPTION_STATE32_COUNT;
				memset(s, 0, sizeof(*s));
				if (has_exception_state) {
					s->trapno = exception_state.trapno;
					s->err = exception_state.err;
					s->faultvaddr = exception_state.fault_address;
				}

				return KERN_SUCCESS;
			}
			case x86_EXCEPTION_STATE64:
			{
				if (*state_count < x86_EXCEPTION_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				// the thread's signal frame can end (and its user state be freed) meanwhile
				thread_lock(thread);
				dtape_thread_user_state_t* current = LIST_FIRST(&dthread->user_states);
				bool has_exception_state = current->has_exception_state;
				dtape_exception_state_t exception_state = current->exception_state;
				thread_unlock(thread);

				x86_exception_state64_t* s = (x86_exception_state64_t*) state;
				*state_count = x86_EXCEPTION_STATE64_COUNT;
				memset(s, 0, sizeof(*s));
				// Known only for signal frames whose state libsystem_kernel supplies. A thread that is not handling
				// an exception reports zeros. XNU answers this flavour for every thread of a task, and debuggers
				// and crash reporters ask for it of all of them, so a failure here would make them give up.
				if (has_exception_state) {
					s->trapno = exception_state.trapno;
					s->err = exception_state.err;
					s->faultvaddr = exception_state.fault_address;
				}

				return KERN_SUCCESS;
			}
			case x86_DEBUG_STATE64:
			{
				if (*state_count < x86_DEBUG_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				if (dtask->architecture != dserver_rpc_architecture_x86_64)
					return KERN_INVALID_ARGUMENT;

				// return the debug state thread_set_state stored
				// (XNU's get_debug_state64: the PCB registers, or zeroed when
				// none was ever set). dr4/dr5 read back 0.
				x86_debug_state64_t* ds = (x86_debug_state64_t*) state;
				ds->dr0 = dthread->debug_state[0];
				ds->dr1 = dthread->debug_state[1];
				ds->dr2 = dthread->debug_state[2];
				ds->dr3 = dthread->debug_state[3];
				ds->dr4 = 0;
				ds->dr5 = 0;
				ds->dr6 = dthread->debug_state[6];
				ds->dr7 = dthread->debug_state[7];
				*state_count = x86_DEBUG_STATE64_COUNT;

				return KERN_SUCCESS;
			}
			default:
				return KERN_INVALID_ARGUMENT;
		}
	}
#endif
#if !(__x86_64__ || __i386__)
	// the x86 guest's registers, as kept by thread_set_state()
	if (dtask->architecture == dserver_rpc_architecture_x86_64 || dtask->architecture == dserver_rpc_architecture_i386) {
		return dtape_thread_x86_state_get(user_state, dtask->architecture, flavor, state, state_count);
	}
#endif
	if (dtask->architecture == dserver_rpc_architecture_arm64) {
		switch (flavor)
		{
			case DTAPE_ARM_THREAD_STATE64:
			{
				if (*state_count < DTAPE_ARM_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				dtape_arm64_thread_state_t* s = (dtape_arm64_thread_state_t*) state;
				*state_count = DTAPE_ARM_THREAD_STATE64_COUNT;

				memcpy(s, &user_state->arm_thread_state, sizeof(*s));

				return KERN_SUCCESS;
			}
			case DTAPE_ARM_NEON_STATE64:
			{
				if (*state_count < DTAPE_ARM_NEON_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				dtape_arm64_float_state_t* s = (dtape_arm64_float_state_t*) state;
				*state_count = DTAPE_ARM_NEON_STATE64_COUNT;

				memcpy(s, &user_state->arm_float_state, sizeof(*s));

				return KERN_SUCCESS;
			}
			case DTAPE_ARM_THREAD_STATE:
			{
				// Unified thread state: return 64-bit for ARM64 tasks
				dtape_arm64_thread_state_t* s = (dtape_arm64_thread_state_t*) state;
				if (*state_count < DTAPE_ARM_THREAD_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;

				*state_count = DTAPE_ARM_THREAD_STATE64_COUNT;
				memcpy(s, &user_state->arm_thread_state, sizeof(*s));

				return KERN_SUCCESS;
			}
			case DTAPE_ARM_DEBUG_STATE64:
			{
				if (*state_count < DTAPE_ARM_DEBUG_STATE64_COUNT)
					return KERN_INVALID_ARGUMENT;
				// all zero for a thread with nothing armed, as XNU returns for a thread with no DebugData
				thread_lock(thread);
				memcpy(state, &dthread->arm_debug_state, sizeof(dtape_arm64_debug_state_t));
				thread_unlock(thread);
				*state_count = DTAPE_ARM_DEBUG_STATE64_COUNT;
				return KERN_SUCCESS;
			}
			default:
				return KERN_INVALID_ARGUMENT;
		}
	}
	return KERN_FAILURE;
}

// How much room thread_get_state() needs for the state of a flavor. _MachineStateCount has the sizes of the host's
// flavors. The flavors of a program that runs under an emulator have other sizes; the biggest state is enough for each
// of them, and thread_get_state() returns the real size.
mach_msg_type_number_t dtape_thread_state_count(thread_t thread, int flavor) {
	const dserver_rpc_architecture_t architecture = dtape_task_for_xnu_task(thread->task)->architecture;
#if __x86_64__ || __i386__
	const bool native = architecture == dserver_rpc_architecture_x86_64 || architecture == dserver_rpc_architecture_i386;
#else
	const bool native = architecture == dserver_rpc_architecture_arm64;
#endif
	return native ? _MachineStateCount[flavor] : THREAD_STATE_MAX;
}

kern_return_t
thread_get_state(
	thread_t                thread,
	int                     flavor,
	thread_state_t          state, /* pointer to OUT array */
	mach_msg_type_number_t  *state_count) /*IN/OUT*/
{
	return thread_get_state_internal(thread, flavor, state, state_count, FALSE);
}

thread_qos_t thread_get_requested_qos(thread_t thread, int* relpri) {
	dtape_stub_safe();
	*relpri = 0;
	return THREAD_QOS_DEFAULT;
};

thread_qos_t thread_user_promotion_qos_for_pri(int priority) {
	dtape_stub_safe();
	return THREAD_QOS_DEFAULT;
};

// XNU records a guard violation on the thread and raises EXC_GUARD when the thread returns to user space: a fatal one
// ends the process, the others only produce a report. darlingserver raises no EXC_GUARD, so the violation has no effect
// on the process. It is logged as a warning the first time a task commits each kind of violation and at debug level
// after that, so that a program repeating one violation in a loop does not flood the log.
void thread_guard_violation(thread_t thread, mach_exception_data_type_t code, mach_exception_data_type_t subcode, boolean_t fatal) {
	dtape_task_t* task = dtape_task_for_xnu_task(thread->task);
	unsigned int type = (unsigned int)EXC_GUARD_DECODE_GUARD_TYPE(code);
	unsigned int flavor = (unsigned int)EXC_GUARD_DECODE_GUARD_FLAVOR(code);
	uint64_t target = EXC_GUARD_DECODE_GUARD_TARGET(code);
	// Mach port flavors are single bits; other guard types share the upper half of the mask
	unsigned int index = (type == GUARD_TYPE_MACH_PORT && flavor != 0) ? (__builtin_ctz(flavor) & 31) : (32 + (type & 31));
	uint64_t bit = 1ULL << index;
	bool first = !task || !(__atomic_fetch_or(&task->guard_violations_logged, bit, __ATOMIC_RELAXED) & bit);

	dtape_log(first ? dtape_log_level_warning : dtape_log_level_debug,
		"guard violation (EXC_GUARD not delivered): type %u, flavor 0x%x, target 0x%llx, subcode 0x%llx%s",
		type, flavor, (unsigned long long)target, (unsigned long long)subcode, fatal ? ", fatal on macOS" : "");
};

void thread_port_with_flavor_notify(mach_msg_header_t* msg) {
	dtape_stub();
};

boolean_t thread_recompute_kernel_promotion_locked(thread_t thread) {
	dtape_stub_safe();
	return FALSE;
};

boolean_t thread_recompute_user_promotion_locked(thread_t thread) {
	dtape_stub_safe();
	return FALSE;
};

void thread_set_pending_block_hint(thread_t thread, block_hint_t block_hint) {
	thread->pending_block_hint = block_hint;
};

kern_return_t thread_set_state_from_user(thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t state_count) {
	return thread_set_state(thread, flavor, state, state_count);
};

void thread_set_eager_preempt(thread_t thread) {
	dtape_stub_safe();
};

void sched_thread_promote_reason(thread_t thread, uint32_t reason, uintptr_t trace_obj) {
	dtape_stub_safe();
};

void sched_thread_unpromote_reason(thread_t thread, uint32_t reason, uintptr_t trace_obj) {
	dtape_stub_safe();
};

void thread_poll_yield(thread_t self) {
	dtape_stub_safe();
};

kern_return_t act_get_state_to_user(thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t* count) {
	// guest-reachable through MIG.
	// As XNU: thread_get_state_to_user() for another thread.
	if (thread == current_thread()) {
		return KERN_INVALID_ARGUMENT;
	}
	return thread_get_state_to_user(thread, flavor, state, count);
};

kern_return_t act_set_state_from_user(thread_t thread, int flavor, thread_state_t state, mach_msg_type_number_t count) {
	// guest-reachable through MIG.
	// As XNU: thread_set_state_from_user() for another thread.
	if (thread == current_thread()) {
		return KERN_INVALID_ARGUMENT;
	}
	return thread_set_state_from_user(thread, flavor, state, count);
};

kern_return_t thread_abort(thread_t thread) {
	// adapted from XNU's thread_abort() and act_abort() in osfmk/kern/thread_act.c.
	// like thread_abort_safely(), this only interrupts waits inside darlingserver; a wait the thread makes
	// itself (e.g. a sleep, which is a Linux nanosleep in libsystem_kernel) continues.
	kern_return_t result = KERN_SUCCESS;

	if (thread == THREAD_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_lock(thread);
	if (!thread->active) {
		result = KERN_TERMINATED;
	} else {
		// an abort that is already pending becomes a full one
		thread->sched_flags |= TH_SFLAG_ABORT;
		thread->sched_flags &= ~TH_SFLAG_ABORTSAFELY;
		// AST_APC makes waits that retry after an interruption give up instead (e.g. the wait for an
		// exception handler's reply in mach_msg_rpc_from_kernel()). thread_abort_safely() doesn't set it,
		// so a promoted safe abort needs it too.
		thread_ast_set(thread, AST_APC);
		clear_wait_internal(thread, THREAD_INTERRUPTED);
	}
	thread_unlock(thread);

	return result;
};

kern_return_t thread_abort_safely(thread_t thread) {
	// this only interrupts waits inside darlingserver;
	// in the LKM, we used to call `kick_process` here
	// (which would presumably interrupt any syscalls).
	// to replicate that, we'd probably have to use another
	// real-time signal with SA_RESTART off.
	//
	// the rest is adapted from XNU's thread_abort_safely() in osfmk/kern/thread_act.c
	thread_lock(thread);
	if (!thread->at_safe_point || clear_wait_internal(thread, THREAD_INTERRUPTED) != KERN_SUCCESS) {
		if (!(thread->sched_flags & TH_SFLAG_ABORT)) {
			thread->sched_flags |= TH_SFLAG_ABORTED_MASK;
		}
	}
	thread_unlock(thread);
	return KERN_SUCCESS;
};

void dtape_thread_returning_to_user(dtape_thread_t* thread) {
	thread_t xthread = &thread->xnu_thread;

	// in XNU, an abort that did not interrupt a wait only lasts until the thread returns to user space,
	// where thread_apc_ast() clears it. our threads "return to user space" when a call replies.
	// (an abort set while the thread was already in user space instead lasts until its next call replies;
	// that covers the window between libsystem_kernel's TSD check and the call that starts the wait.)
	if (!(xthread->sched_flags & TH_SFLAG_ABORTED_MASK)) {
		return;
	}

	thread_lock(xthread);
	xthread->sched_flags &= ~TH_SFLAG_ABORTED_MASK;
	thread_ast_clear(xthread, AST_APC);
	thread_unlock(xthread);
};

kern_return_t thread_convert_thread_state(thread_t thread, int direction, thread_state_flavor_t flavor, thread_state_t in_state, mach_msg_type_number_t in_state_count, thread_state_t out_state, mach_msg_type_number_t* out_state_count) {
	// guest-reachable through MIG.
	// XNU's checks; on x86 the state needs no conversion between threads (no pointer authentication).
	if (direction != THREAD_CONVERT_THREAD_STATE_TO_SELF && direction != THREAD_CONVERT_THREAD_STATE_FROM_SELF) {
		return KERN_INVALID_ARGUMENT;
	}
	if (thread == THREAD_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	if (in_state_count > *out_state_count) {
		return KERN_INSUFFICIENT_BUFFER_SIZE;
	}
	memcpy(out_state, in_state, in_state_count * sizeof(uint32_t));
	*out_state_count = in_state_count;
	return KERN_SUCCESS;
};

kern_return_t thread_create_from_user(task_t task, thread_t* new_thread) {
	// guest-reachable through MIG.
	// Threads are Linux threads the process makes itself (bsdthread_create); one cannot be made from outside.
	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t thread_create_running_from_user(task_t task, int flavor, thread_state_t new_state, mach_msg_type_number_t new_state_count, thread_t* new_thread) {
	// guest-reachable through MIG.
	// Threads are Linux threads the process makes itself (bsdthread_create); one cannot be made from outside.
	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t thread_depress_abort_from_user(thread_t thread) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t thread_info(thread_t xthread, thread_flavor_t flavor, thread_info_t thread_info_out, mach_msg_type_number_t* thread_info_count) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);

	switch (flavor) {
		case THREAD_IDENTIFIER_INFO: {
			if (*thread_info_count < THREAD_IDENTIFIER_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			*thread_info_count = THREAD_IDENTIFIER_INFO_COUNT;

			thread_identifier_info_t info = (thread_identifier_info_t)thread_info_out;

			thread_lock(xthread);

			info->thread_id = xthread->thread_id;
			info->thread_handle = thread->pthread_handle;
			info->dispatch_qaddr = thread->dispatch_qaddr;

			thread_unlock(xthread);

			return KERN_SUCCESS;
		};

		case THREAD_BASIC_INFO: {
			if (*thread_info_count < THREAD_BASIC_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			*thread_info_count = THREAD_BASIC_INFO_COUNT;

			thread_basic_info_t info = (thread_basic_info_t) thread_info_out;
			dtape_thread_state_t thread_state = -1;

			thread_lock(xthread);

			// cpu_usage and sleep_time are not tracked: they stay 0
			info->cpu_usage = 0;
			info->flags = 0;
			info->policy = 0;
			info->sleep_time = 0;
			info->system_time.seconds = 0;
			info->system_time.microseconds = 0;
			info->user_time.seconds = 0;
			info->user_time.microseconds = 0;

			info->suspend_count = xthread->user_stop_count;

			thread_unlock(xthread);

			// the CPU time of the thread as Linux counts it
			{
				uint64_t user_ns;
				uint64_t system_ns;

				if (dtape_hooks->thread_get_stats(thread->context, &user_ns, &system_ns)) {
					info->user_time.seconds = user_ns / NSEC_PER_SEC;
					info->user_time.microseconds = (user_ns % NSEC_PER_SEC) / NSEC_PER_USEC;
					info->system_time.seconds = system_ns / NSEC_PER_SEC;
					info->system_time.microseconds = (system_ns % NSEC_PER_SEC) / NSEC_PER_USEC;
				}
			}

			// check if the thread is currently waiting suspended; in that case, the `thread_get_state` hook will
			// report that it is waiting interruptibly (because that's what Linux sees), but we know that it's
			// actually "stopped" waiting for us to resume it.
			dtape_mutex_lock(&thread->suspension_mutex);
			if (thread->waiting_suspended) {
				thread_state = dtape_thread_state_stopped;
			}
			dtape_mutex_unlock(&thread->suspension_mutex);

			if (thread_state == -1 && xthread == current_thread()) {
				// the calling thread is running, even though Linux sees it blocked in its call to the server
				thread_state = dtape_thread_state_running;
			}

			if (thread_state == -1) {
				thread_state = dtape_hooks->thread_get_state(thread->context);
			}

			switch (thread_state) {
				case dtape_thread_state_dead:
					info->run_state = 0;
					break;
				case dtape_thread_state_running:
					info->run_state = TH_STATE_RUNNING;
					break;
				case dtape_thread_state_stopped:
					info->run_state = TH_STATE_STOPPED;
					break;
				case dtape_thread_state_interruptible:
					info->run_state = TH_STATE_WAITING;
					break;
				case dtape_thread_state_uninterruptible:
					info->run_state = TH_STATE_UNINTERRUPTIBLE;
					break;
				default:
					panic("invalid thread state: %d; this should be impossible", thread_state);
			}

			return KERN_SUCCESS;
		};

		case THREAD_EXTENDED_INFO: {
			if (*thread_info_count < THREAD_EXTENDED_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			thread_extended_info_t info = (thread_extended_info_t)thread_info_out;
			uint64_t user_ns = 0;
			uint64_t system_ns = 0;

			memset(info, 0, sizeof(*info));

			// the CPU times of the thread come from Linux; the thread's state is derived the same way as for THREAD_BASIC_INFO
			if (!dtape_hooks->thread_get_stats(thread->context, &user_ns, &system_ns)) {
				// the thread has already exited
				return KERN_TERMINATED;
			}

			thread_basic_info_data_t basic;
			mach_msg_type_number_t basic_count = THREAD_BASIC_INFO_COUNT;
			kern_return_t kr = thread_info(xthread, THREAD_BASIC_INFO, (thread_info_t)&basic, &basic_count);
			if (kr != KERN_SUCCESS) {
				return kr;
			}

			// empty until the thread names itself, also for a main thread. Linux's own thread name would be that of the
			// program that loads the Mach-O file, and cuts names to 15 characters
			thread_lock(xthread);
			dtape_copy_thread_name(info->pth_name, thread->user_name, sizeof(info->pth_name));
			thread_unlock(xthread);

			info->pth_user_time = user_ns;
			info->pth_system_time = system_ns;
			info->pth_cpu_usage = 0;
			info->pth_policy = POLICY_TIMESHARE;
			info->pth_run_state = basic.run_state;
			info->pth_flags = 0;
			info->pth_sleep_time = 0;

			// Darling keeps no per-thread scheduling state, so every thread reports the priorities of a default timeshare thread
			info->pth_curpri = BASEPRI_DEFAULT;
			info->pth_priority = BASEPRI_DEFAULT;
			info->pth_maxpriority = MAXPRI_USER;

			*thread_info_count = THREAD_EXTENDED_INFO_COUNT;
			return KERN_SUCCESS;
		};

		default:
			// the flavor is guest-controlled: reject it as XNU does, never abort the server
			dtape_log_debug("%s: unsupported flavor %u", __FUNCTION__, flavor);
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t thread_policy(thread_t thread, policy_t policy, policy_base_t base, mach_msg_type_number_t count, boolean_t set_limit) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

// QoS requested by the current pthread is recorded independently of the default.
// Each flavor fills in only its own count; `get_default` is left as passed unless noted.
kern_return_t thread_policy_get(thread_t thread, thread_policy_flavor_t flavor, thread_policy_t policy_info, mach_msg_type_number_t* count, boolean_t* get_default) {
	if (!thread || !policy_info || !count || !get_default) {
		return KERN_INVALID_ARGUMENT;
	}

	switch (flavor) {
		case THREAD_EXTENDED_POLICY: {
			// QUIRK: a count smaller than THREAD_EXTENDED_POLICY_COUNT is not an error for this flavor:
			// the call succeeds and returns nothing, with the count unchanged (0 stays 0).
			// Not documented. Evidence: black-box observation on macOS 27, arm64 and x86_64 under
			// Rosetta (tier 2).
			// Test: tests/src/thread_policy_get.c (main tree), "EXTENDED with count 0".
			if (*count < THREAD_EXTENDED_POLICY_COUNT) {
				return KERN_SUCCESS;
			}
			((thread_extended_policy_t)policy_info)->timeshare = TRUE;
			*count = THREAD_EXTENDED_POLICY_COUNT;
			return KERN_SUCCESS;
		}

		case THREAD_TIME_CONSTRAINT_POLICY: {
			if (*count < THREAD_TIME_CONSTRAINT_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			if (!*get_default && thread->sched_mode == TH_MODE_REALTIME) {
				// a real-time thread reports the policy it was given (thread_policy_set)
				thread_time_constraint_policy_t info = (thread_time_constraint_policy_t)policy_info;
				info->period = thread->realtime.period;
				info->computation = thread->realtime.computation;
				info->constraint = thread->realtime.constraint;
				info->preemptible = thread->realtime.preemptible;
				*count = THREAD_TIME_CONSTRAINT_POLICY_COUNT;
				return KERN_SUCCESS;
			}
			// QUIRK: a thread that is not real-time reports period 0, computation 5 ms, constraint
			// 10 ms (both in absolute time units) and preemptible TRUE, and get_default is set to TRUE.
			// Not documented. Evidence: black-box observation on macOS 27, arm64 and x86_64 under
			// Rosetta (tier 2).
			// Test: tests/src/thread_policy_get.c (main tree), "TIME_CONSTRAINT".
			thread_time_constraint_policy_t info = (thread_time_constraint_policy_t)policy_info;
			uint64_t computation, constraint;
			nanoseconds_to_absolutetime(5 * NSEC_PER_MSEC, &computation);
			nanoseconds_to_absolutetime(10 * NSEC_PER_MSEC, &constraint);
			// nanoseconds_to_absolutetime() is the identity here: an arm64 task counts ticks
			computation = dtape_current_task_ns_to_mach_units(computation);
			constraint = dtape_current_task_ns_to_mach_units(constraint);
			info->period = 0;
			info->computation = (uint32_t)computation;
			info->constraint = (uint32_t)constraint;
			info->preemptible = TRUE;
			*count = THREAD_TIME_CONSTRAINT_POLICY_COUNT;
			*get_default = TRUE;
			return KERN_SUCCESS;
		}

		case THREAD_PRECEDENCE_POLICY:
			if (*count < THREAD_PRECEDENCE_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			((thread_precedence_policy_t)policy_info)->importance = 0;
			*count = THREAD_PRECEDENCE_POLICY_COUNT;
			return KERN_SUCCESS;

		case THREAD_LATENCY_QOS_POLICY:
			if (*count < THREAD_LATENCY_QOS_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			((thread_latency_qos_policy_t)policy_info)->thread_latency_qos_tier = LATENCY_QOS_TIER_UNSPECIFIED;
			*count = THREAD_LATENCY_QOS_POLICY_COUNT;
			return KERN_SUCCESS;

		case THREAD_THROUGHPUT_QOS_POLICY:
			if (*count < THREAD_THROUGHPUT_QOS_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			((thread_throughput_qos_policy_t)policy_info)->thread_throughput_qos_tier = THROUGHPUT_QOS_TIER_UNSPECIFIED;
			*count = THREAD_THROUGHPUT_QOS_POLICY_COUNT;
			return KERN_SUCCESS;

		case THREAD_QOS_POLICY: {
			if (*count < THREAD_QOS_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			// QUIRK: a thread with no QoS set reports THREAD_QOS_LEGACY with relative priority 0, but
			// the default asked for with get_default TRUE is THREAD_QOS_UNSPECIFIED.
			// Not documented. Evidence: black-box observation on macOS 27, arm64 and x86_64 under
			// Rosetta (tier 2).
			// Test: tests/src/thread_policy_get.c (main tree), "QOS".
			thread_qos_policy_t info = (thread_qos_policy_t)policy_info;
			info->qos_tier = THREAD_QOS_UNSPECIFIED;
			info->tier_importance = 0;
			if (!*get_default) {
				thread_mtx_lock(thread);
				info->qos_tier = thread->requested_policy.thrp_qos;
				info->tier_importance = -(int)thread->requested_policy.thrp_qos_relprio;
				thread_mtx_unlock(thread);
				if (info->qos_tier == THREAD_QOS_UNSPECIFIED)
					info->qos_tier = THREAD_QOS_LEGACY;
			}
			*count = THREAD_QOS_POLICY_COUNT;
			return KERN_SUCCESS;
		}

		// QUIRK: affinity sets are not supported (KERN_NOT_SUPPORTED), and the private
		// THREAD_POLICY_STATE flavor is refused with KERN_PROTECTION_FAILURE for an ordinary caller.
		// Not documented. Evidence: black-box observation on macOS 27, arm64 and x86_64 under
		// Rosetta (tier 2).
		// Test: tests/src/thread_policy_get.c (main tree), "AFFINITY" and "POLICY_STATE".
		case THREAD_AFFINITY_POLICY:
			return KERN_NOT_SUPPORTED;
		case THREAD_POLICY_STATE:
			return KERN_PROTECTION_FAILURE;

		// THREAD_BACKGROUND_POLICY and THREAD_QOS_POLICY_OVERRIDE can be set but not read
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

// BSDTHREAD_CTL_SET_SELF acts on the caller's own thread. The public Mach
// thread_policy_set entry point follows separate access and policy rules.
int dtape_thread_set_requested_qos(int32_t qos_tier, int32_t tier_importance) {
	if (qos_tier <= THREAD_QOS_UNSPECIFIED || qos_tier >= THREAD_QOS_LAST ||
			tier_importance < THREAD_QOS_MIN_TIER_IMPORTANCE || tier_importance > 0) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_t thread = current_thread();
	if (thread == THREAD_NULL)
		return KERN_INVALID_ARGUMENT;

	thread_mtx_lock(thread);
	if (!thread->active) {
		thread_mtx_unlock(thread);
		return KERN_TERMINATED;
	}
	thread->requested_policy.thrp_qos = qos_tier;
	thread->requested_policy.thrp_qos_relprio = -tier_importance;
	thread_mtx_unlock(thread);
	return KERN_SUCCESS;
}

kern_return_t thread_policy_set(thread_t thread, thread_policy_flavor_t flavor, thread_policy_t policy_info, mach_msg_type_number_t count) {
	// The policies are not applied (Linux schedules the thread), but a thread's scheduling mode is recorded as XNU's
	// thread_policy_set_internal() sets it: XNU lets only a real-time thread join a COREAUDIO work interval
	// (work_interval.c, thread_set_work_interval()), which os_workgroup_join of an AudioWorkIntervalCreate workgroup does
	// after making its thread real-time. XNU's min/max real-time quantum checks are left out (no sched_prim here).
	if (thread == THREAD_NULL || !policy_info) {
		return KERN_INVALID_ARGUMENT;
	}
	switch (flavor) {
		case THREAD_TIME_CONSTRAINT_POLICY: {
			if (count < THREAD_TIME_CONSTRAINT_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			thread_time_constraint_policy_t info = (thread_time_constraint_policy_t)policy_info;
			if (info->computation == 0 || info->constraint < info->computation) {
				return KERN_INVALID_ARGUMENT;
			}
			thread_lock(thread);
			thread->realtime.period = info->period;
			thread->realtime.computation = info->computation;
			thread->realtime.constraint = info->constraint;
			thread->realtime.preemptible = info->preemptible;
			thread->sched_mode = TH_MODE_REALTIME;
			thread_unlock(thread);
			return KERN_SUCCESS;
		}
		case THREAD_EXTENDED_POLICY: // == THREAD_STANDARD_POLICY
			// back to time sharing, as XNU's thread_set_mode_and_absolute_pri() for these
			thread_lock(thread);
			if (thread->sched_mode == TH_MODE_REALTIME) {
				thread->sched_mode = TH_MODE_TIMESHARE;
			}
			thread_unlock(thread);
			return KERN_SUCCESS;
		default:
			dtape_stub_safe();
			return KERN_SUCCESS;
	}
};

// Takes ownership of the new voucher reference. `ledger` is that voucher's.
static void thread_replace_voucher(thread_t thread, ipc_voucher_t voucher, mach_port_name_t name, ledger_t ledger) {
	thread_mtx_lock(thread);
	ipc_voucher_t old_voucher = thread->ith_voucher;
	thread->ith_voucher = voucher;
	thread->ith_voucher_name = name;
	thread_mtx_unlock(thread);
	// this bills the old voucher's ledger, which only that voucher keeps alive
	bank_swap_thread_bank_ledger(thread, ledger);
	ipc_voucher_release(old_voucher);
}

void bank_swap_thread_bank_ledger(thread_t thread, ledger_t new_ledger) {
	if (thread->t_bankledger == new_ledger) {
		return;
	}

	dtape_thread_t* dtape_thread = dtape_thread_for_xnu_thread(thread);
	uint64_t elapsed = 0;
	bool sampled = dtape_hooks->thread_get_cpu_time(dtape_thread->context, &elapsed);

	thread_lock(thread);
	ledger_t old_ledger = thread->t_bankledger;
	uint64_t previous = thread->t_deduct_bank_ledger_time;
	bool bill = old_ledger != LEDGER_NULL && sampled && dtape_thread->bank_cpu_sample_valid && elapsed >= previous;
	thread->t_bankledger = new_ledger;
	thread->t_deduct_bank_ledger_time = elapsed;
	dtape_thread->bank_cpu_sample_valid = sampled;
	thread_unlock(thread);

	if (bill) {
		ledger_credit_nocheck(old_ledger, bank_ledgers.cpu_time, elapsed - previous);
	}
}

kern_return_t thread_set_mach_voucher(thread_t thread, ipc_voucher_t voucher) {
	// guest-reachable through MIG.
	// XNU allows this for the caller or an unstarted thread. Darling does not
	// track that state for user threads here, so require the calling thread.
	if (thread == THREAD_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	if (thread != current_thread()) {
		return KERN_INVALID_ARGUMENT;
	}

	ledger_t ledger = LEDGER_NULL;
	if (voucher != IPC_VOUCHER_NULL) {
		kern_return_t result = bank_get_bank_ledger_thread_group_and_persona(voucher, &ledger, NULL, NULL);
		if (result != KERN_SUCCESS) {
			return result;
		}
	}
	ipc_voucher_reference(voucher);
	thread_replace_voucher(thread, voucher, MACH_PORT_NULL, ledger);
	return KERN_SUCCESS;
};

kern_return_t thread_set_voucher_name(mach_port_name_t name) {
	if (name == MACH_PORT_DEAD) {
		return KERN_INVALID_RIGHT;
	}

	ipc_voucher_t voucher = IPC_VOUCHER_NULL;
	if (name != MACH_PORT_NULL) {
		voucher = convert_port_name_to_voucher(name);
		if (voucher == IPC_VOUCHER_NULL) {
			return KERN_INVALID_ARGUMENT;
		}
	}

	ledger_t ledger = LEDGER_NULL;
	if (voucher != IPC_VOUCHER_NULL) {
		kern_return_t result = bank_get_bank_ledger_thread_group_and_persona(voucher, &ledger, NULL, NULL);
		if (result != KERN_SUCCESS) {
			ipc_voucher_release(voucher);
			return result;
		}
	}

	thread_replace_voucher(current_thread(), voucher, name, ledger);
	return KERN_SUCCESS;
}

int dtape_thread_set_voucher(uint32_t voucher_name) {
	return thread_set_voucher_name(voucher_name);
}

kern_return_t thread_set_policy(thread_t thread, processor_set_t pset, policy_t policy, policy_base_t base, mach_msg_type_number_t base_count, policy_limit_t limit, mach_msg_type_number_t limit_count) {
	// guest-reachable through MIG.
	// XNU's argument checks (osfmk/kern/mk_sp.c); the policy itself is not applied (Linux schedules the thread),
	// as thread_policy() / thread_policy_set() here.
	int max, bas;
	if (thread == THREAD_NULL || pset == PROCESSOR_SET_NULL || pset != &pset0) {
		return KERN_INVALID_ARGUMENT;
	}
	if (invalid_policy(policy)) {
		return KERN_INVALID_ARGUMENT;
	}
	switch (policy) {
		case POLICY_RR:
			if (base_count != POLICY_RR_BASE_COUNT || limit_count != POLICY_RR_LIMIT_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			bas = ((policy_rr_base_t)base)->base_priority;
			max = ((policy_rr_limit_t)limit)->max_priority;
			break;
		case POLICY_FIFO:
			if (base_count != POLICY_FIFO_BASE_COUNT || limit_count != POLICY_FIFO_LIMIT_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			bas = ((policy_fifo_base_t)base)->base_priority;
			max = ((policy_fifo_limit_t)limit)->max_priority;
			break;
		case POLICY_TIMESHARE:
			if (base_count != POLICY_TIMESHARE_BASE_COUNT || limit_count != POLICY_TIMESHARE_LIMIT_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			bas = ((policy_timeshare_base_t)base)->base_priority;
			max = ((policy_timeshare_limit_t)limit)->max_priority;
			break;
		default:
			return KERN_INVALID_POLICY;
	}
	if (invalid_pri(bas) || invalid_pri(max)) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t thread_wire(host_priv_t host_priv, thread_t thread, boolean_t wired) {
	// guest-reachable through MIG.
	// XNU's thread_wire_internal(): only the current thread, and only a VM-privilege flag.
	if (host_priv == NULL || thread != current_thread()) {
		return KERN_INVALID_ARGUMENT;
	}
	if (wired) {
		thread->options |= TH_OPT_VMPRIV;
	} else {
		thread->options &= ~TH_OPT_VMPRIV;
	}
	return KERN_SUCCESS;
};

kern_return_t thread_getstatus_to_user(thread_t thread, int flavor, thread_state_t tstate, mach_msg_type_number_t* count) {
	return thread_get_state_to_user(thread, flavor, tstate, count);
};

kern_return_t thread_setstatus_from_user(thread_t thread, int flavor, thread_state_t tstate, mach_msg_type_number_t count) {
	return thread_set_state_from_user(thread, flavor, tstate, count);
};

boolean_t thread_should_abort(thread_t thread) {
	dtape_stub();
	return FALSE;
};

static wait_result_t thread_handoff_internal(thread_t thread, thread_continue_t continuation, void* parameter, thread_handoff_option_t option) {
	if (thread != THREAD_NULL) {
		if (continuation == NULL || (option & THREAD_HANDOFF_SETRUN_NEEDED)) {
			thread_deallocate_safe(thread);
		}

		// in the real thread_handoff_internal(), an attempt is made to grab the thread to handoff to.
		// if it could not be pulled from its runq, the current thread simply blocks with thread_block_parameter().
		// therefore, it's not necessary to actually handoff to the given thread, so we don't do that, in order to make our implementation easier.
	}

	return thread_block_parameter(continuation, parameter);
};

void thread_hold(thread_t xthread) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	dtape_log_debug("sigexc: thread_hold(%p)\n", xthread);
	// CHECKME: the LKM was always sending the signal whenever thread_hold got called;
	//          we mimic XNU here instead. check whether this actually works as expected.
	libsimple_lock_lock(&thread->suspension_gate);
	bool first = xthread->suspend_count++ == 0;
	libsimple_lock_unlock(&thread->suspension_gate);
	if (first) {
		// This signal leads to sigexc.c which will end up calling darlingserver;
		// darlingserver will hold the caller so long as the suspend_count > 0.
		dtape_hooks->thread_send_signal(thread->context, LINUX_SIGRTMIN);
	}
};

void thread_release(thread_t xthread) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	dtape_log_debug("sigexc: thread_release(%p)\n", xthread);
	// see dtape_thread_wait_while_user_suspended(). only the park is woken: the thread may also wait for something
	// else, e.g. the reply to its exception, if it was suspended and resumed while it handled the exception.
	libsimple_lock_lock(&thread->suspension_gate);
	if (--xthread->suspend_count == 0 && thread->parked_suspended) {
		dtape_hooks->thread_resume(thread->context);
	}
	libsimple_lock_unlock(&thread->suspension_gate);
};

void thread_wait(thread_t xthread, boolean_t until_not_runnable) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(xthread);
	// like XNU's, this returns once the thread no longer runs user code: once it waits suspended, or while it waits
	// for its exception to be handled. the latter matters for exception handlers that suspend the faulting thread
	// before they reply; the thread can't take the suspension signal before it has the reply.
	//
	// Or once it is dying, as XNU's returns for a terminated thread. A thread suspended while it exits never parks:
	// mldr's __darling_thread_terminate blocks every signal before it checks out, so the suspension signal is never
	// handled, and thread_suspend() waited for ever (a stop-the-world collector that suspends every thread of a task
	// hung on a short-lived one).
	dtape_mutex_lock(&thread->suspension_mutex);
	while (!thread->waiting_suspended && !thread->processing_signal &&
	    !__atomic_load_n(&thread->suspension_dying, __ATOMIC_ACQUIRE)) {
		dtape_condvar_wait(&thread->suspension_condvar, &thread->suspension_mutex);
	}
	dtape_mutex_unlock(&thread->suspension_mutex);
};

// ignore the lock timeout
#define LockTimeOutUsec UINT32_MAX

// <copied from="xnu://7195.141.2/osfmk/kern/sched_prim.c">

/*
 *	thread_wakeup_prim:
 *
 *	Common routine for thread_wakeup, thread_wakeup_with_result,
 *	and thread_wakeup_one.
 *
 */
kern_return_t
thread_wakeup_prim(
	event_t          event,
	boolean_t        one_thread,
	wait_result_t    result)
{
	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	struct waitq *wq = global_eventq(event);

	if (one_thread) {
		return waitq_wakeup64_one(wq, CAST_EVENT64_T(event), result, WAITQ_ALL_PRIORITIES);
	} else {
		return waitq_wakeup64_all(wq, CAST_EVENT64_T(event), result, WAITQ_ALL_PRIORITIES);
	}
}

/*
 * Wakeup a specified thread if and only if it's waiting for this event
 */
kern_return_t
thread_wakeup_thread(
	event_t         event,
	thread_t        thread)
{
	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	if (__improbable(thread == THREAD_NULL)) {
		panic("%s() called with THREAD_NULL", __func__);
	}

	struct waitq *wq = global_eventq(event);

	return waitq_wakeup64_thread(wq, CAST_EVENT64_T(event), thread, THREAD_AWAKENED);
}

/*
 *	assert_wait:
 *
 *	Assert that the current thread is about to go to
 *	sleep until the specified event occurs.
 */
wait_result_t
assert_wait(
	event_t                         event,
	wait_interrupt_t        interruptible)
{
	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
	    MACHDBG_CODE(DBG_MACH_SCHED, MACH_WAIT) | DBG_FUNC_NONE,
	    VM_KERNEL_UNSLIDE_OR_PERM(event), 0, 0, 0, 0);

	struct waitq *waitq;
	waitq = global_eventq(event);
	return waitq_assert_wait64(waitq, CAST_EVENT64_T(event), interruptible, TIMEOUT_WAIT_FOREVER);
}

wait_result_t
assert_wait_timeout(
	event_t                         event,
	wait_interrupt_t        interruptible,
	uint32_t                        interval,
	uint32_t                        scale_factor)
{
	thread_t                        thread = current_thread();
	wait_result_t           wresult;
	uint64_t                        deadline;
	spl_t                           s;

	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	struct waitq *waitq;
	waitq = global_eventq(event);

	s = splsched();
	waitq_lock(waitq);

	clock_interval_to_deadline(interval, scale_factor, &deadline);

	KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
	    MACHDBG_CODE(DBG_MACH_SCHED, MACH_WAIT) | DBG_FUNC_NONE,
	    VM_KERNEL_UNSLIDE_OR_PERM(event), interruptible, deadline, 0, 0);

	wresult = waitq_assert_wait64_locked(waitq, CAST_EVENT64_T(event),
	    interruptible,
	    TIMEOUT_URGENCY_SYS_NORMAL,
	    deadline, TIMEOUT_NO_LEEWAY,
	    thread);

	waitq_unlock(waitq);
	splx(s);
	return wresult;
}

wait_result_t
assert_wait_deadline(
	event_t                         event,
	wait_interrupt_t        interruptible,
	uint64_t                        deadline)
{
	thread_t                        thread = current_thread();
	wait_result_t           wresult;
	spl_t                           s;

	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	struct waitq *waitq;
	waitq = global_eventq(event);

	s = splsched();
	waitq_lock(waitq);

	KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
	    MACHDBG_CODE(DBG_MACH_SCHED, MACH_WAIT) | DBG_FUNC_NONE,
	    VM_KERNEL_UNSLIDE_OR_PERM(event), interruptible, deadline, 0, 0);

	wresult = waitq_assert_wait64_locked(waitq, CAST_EVENT64_T(event),
	    interruptible,
	    TIMEOUT_URGENCY_SYS_NORMAL, deadline,
	    TIMEOUT_NO_LEEWAY, thread);
	waitq_unlock(waitq);
	splx(s);
	return wresult;
}

wait_result_t
assert_wait_deadline_with_leeway(
	event_t                         event,
	wait_interrupt_t        interruptible,
	wait_timeout_urgency_t  urgency,
	uint64_t                        deadline,
	uint64_t                        leeway)
{
	thread_t                        thread = current_thread();
	wait_result_t           wresult;
	spl_t                           s;

	if (__improbable(event == NO_EVENT)) {
		panic("%s() called with NO_EVENT", __func__);
	}

	struct waitq *waitq;
	waitq = global_eventq(event);

	s = splsched();
	waitq_lock(waitq);

	KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
	    MACHDBG_CODE(DBG_MACH_SCHED, MACH_WAIT) | DBG_FUNC_NONE,
	    VM_KERNEL_UNSLIDE_OR_PERM(event), interruptible, deadline, 0, 0);

	wresult = waitq_assert_wait64_locked(waitq, CAST_EVENT64_T(event),
	    interruptible,
	    urgency, deadline, leeway,
	    thread);
	waitq_unlock(waitq);
	splx(s);
	return wresult;
}

/*
 *	Routine: clear_wait_internal
 *
 *		Clear the wait condition for the specified thread.
 *		Start the thread executing if that is appropriate.
 *	Arguments:
 *		thread		thread to awaken
 *		result		Wakeup result the thread should see
 *	Conditions:
 *		At splsched
 *		the thread is locked.
 *	Returns:
 *		KERN_SUCCESS		thread was rousted out a wait
 *		KERN_FAILURE		thread was waiting but could not be rousted
 *		KERN_NOT_WAITING	thread was not waiting
 */
__private_extern__ kern_return_t
clear_wait_internal(
	thread_t                thread,
	wait_result_t   wresult)
{
	uint32_t        i = LockTimeOutUsec;
	struct waitq *waitq = thread->waitq;

	do {
		if (wresult == THREAD_INTERRUPTED && (thread->state & TH_UNINT)) {
			return KERN_FAILURE;
		}

		if (waitq != NULL) {
			if (!waitq_pull_thread_locked(waitq, thread)) {
				thread_unlock(thread);
				delay(1);
				if (i > 0 && !machine_timeout_suspended()) {
					i--;
				}
				thread_lock(thread);
				if (waitq != thread->waitq) {
					return KERN_NOT_WAITING;
				}
				continue;
			}
		}

		/* TODO: Can we instead assert TH_TERMINATE is not set?  */
		if ((thread->state & (TH_WAIT | TH_TERMINATE)) == TH_WAIT) {
			return thread_go(thread, wresult, WQ_OPTION_NONE);
		} else {
			return KERN_NOT_WAITING;
		}
	} while (i > 0);

	panic("clear_wait_internal: deadlock: thread=%p, wq=%p, cpu=%d\n",
	    thread, waitq, cpu_number());

	return KERN_FAILURE;
}


/*
 *	clear_wait:
 *
 *	Clear the wait condition for the specified thread.  Start the thread
 *	executing if that is appropriate.
 *
 *	parameters:
 *	  thread		thread to awaken
 *	  result		Wakeup result the thread should see
 */
kern_return_t
clear_wait(
	thread_t                thread,
	wait_result_t   result)
{
	kern_return_t ret;
	spl_t           s;

	s = splsched();
	thread_lock(thread);
	ret = clear_wait_internal(thread, result);
	thread_unlock(thread);
	splx(s);
	return ret;
}

/*
 *	Thread wait timer expiration.
 */
void
thread_timer_expire(
	void                    *p0,
	__unused void   *p1)
{
	thread_t                thread = p0;
	spl_t                   s;

	assert_thread_magic(thread);

	s = splsched();
	thread_lock(thread);
	if (--thread->wait_timer_active == 0) {
		if (thread->wait_timer_is_set) {
			thread->wait_timer_is_set = FALSE;
			clear_wait_internal(thread, THREAD_TIMED_OUT);
		}
	}
	thread_unlock(thread);
	splx(s);
}

/*
 *	assert_wait_queue:
 *
 *	Return the global waitq for the specified event
 */
struct waitq *
assert_wait_queue(
	event_t                         event)
{
	return global_eventq(event);
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/thread.c">

kern_return_t
thread_assign(
	__unused thread_t                       thread,
	__unused processor_set_t        new_pset)
{
	return KERN_FAILURE;
}

/*
 *	thread_assign_default:
 *
 *	Special version of thread_assign for assigning threads to default
 *	processor set.
 */
kern_return_t
thread_assign_default(
	thread_t                thread)
{
	return thread_assign(thread, &pset0);
}

/*
 *	thread_get_assignment
 *
 *	Return current assignment for this thread.
 */
kern_return_t
thread_get_assignment(
	thread_t                thread,
	processor_set_t *pset)
{
	if (thread == NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	*pset = &pset0;

	return KERN_SUCCESS;
}

/*
 *  thread_get_mach_voucher - return a voucher reference for the specified thread voucher
 *
 *  Conditions:  nothing locked
 *
 *  NOTE:       At the moment, there is no distinction between the current and effective
 *		vouchers because we only set them at the thread level currently.
 */
kern_return_t
thread_get_mach_voucher(
	thread_act_t            thread,
	mach_voucher_selector_t __unused which,
	ipc_voucher_t           *voucherp)
{
	ipc_voucher_t           voucher;

	if (THREAD_NULL == thread) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_mtx_lock(thread);
	voucher = thread->ith_voucher;

	if (IPC_VOUCHER_NULL != voucher) {
		ipc_voucher_reference(voucher);
		thread_mtx_unlock(thread);
		*voucherp = voucher;
		return KERN_SUCCESS;
	}

	thread_mtx_unlock(thread);

	*voucherp = IPC_VOUCHER_NULL;
	return KERN_SUCCESS;
}

/*
 *  thread_swap_mach_voucher - swap a voucher reference for the specified thread voucher
 *
 *  Conditions: callers holds a reference on the new and presumed old voucher(s).
 *		nothing locked.
 *
 *  This function is no longer supported.
 */
kern_return_t
thread_swap_mach_voucher(
	__unused thread_t               thread,
	__unused ipc_voucher_t          new_voucher,
	ipc_voucher_t                   *in_out_old_voucher)
{
	/*
	 * Currently this function is only called from a MIG generated
	 * routine which doesn't release the reference on the voucher
	 * addressed by in_out_old_voucher. To avoid leaking this reference,
	 * a call to release it has been added here.
	 */
	ipc_voucher_release(*in_out_old_voucher);
	return KERN_NOT_SUPPORTED;
}

kern_return_t
kernel_thread_start_priority(
	thread_continue_t       continuation,
	void                            *parameter,
	integer_t                       priority,
	thread_t                        *new_thread)
{
	kern_return_t   result;
	thread_t                thread;

	result = kernel_thread_create(continuation, parameter, priority, &thread);
	if (result != KERN_SUCCESS) {
		return result;
	}

	*new_thread = thread;

	thread_mtx_lock(thread);
	thread_start(thread);
	thread_mtx_unlock(thread);

	return result;
}

kern_return_t
kernel_thread_start(
	thread_continue_t       continuation,
	void                            *parameter,
	thread_t                        *new_thread)
{
	return kernel_thread_start_priority(continuation, parameter, -1, new_thread);
}

uint64_t
thread_tid(
	thread_t        thread)
{
	return thread != THREAD_NULL? thread->thread_id: 0;
}

/*
 *	thread_read_deallocate:
 *
 *	Drop a reference on thread read port.
 */
void
thread_read_deallocate(
	thread_read_t                thread_read)
{
	return thread_deallocate((thread_t)thread_read);
}

/*
 *	thread_inspect_deallocate:
 *
 *	Drop a thread inspection reference.
 */
void
thread_inspect_deallocate(
	thread_inspect_t                thread_inspect)
{
	return thread_deallocate((thread_t)thread_inspect);
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/syscall_subr.c">

void
thread_handoff_parameter(thread_t thread, thread_continue_t continuation,
    void *parameter, thread_handoff_option_t option)
{
	thread_handoff_internal(thread, continuation, parameter, option);
	panic("NULL continuation passed to %s", __func__);
	__builtin_unreachable();
}

wait_result_t
thread_handoff_deallocate(thread_t thread, thread_handoff_option_t option)
{
	return thread_handoff_internal(thread, NULL, NULL, option);
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/thread_act.c">

/*
 * Internal routine to mark a thread as waiting
 * right after it has been created.  The caller
 * is responsible to call wakeup()/thread_wakeup()
 * or thread_terminate() to get it going.
 *
 * Always called with the thread mutex locked.
 *
 * Task and task_threads mutexes also held
 * (so nobody can set the thread running before
 * this point)
 *
 * Converts TH_UNINT wait to THREAD_INTERRUPTIBLE
 * to allow termination from this point forward.
 */
void
thread_start_in_assert_wait(
	thread_t                        thread,
	event_t             event,
	wait_interrupt_t    interruptible)
{
	struct waitq *waitq = assert_wait_queue(event);
	wait_result_t wait_result;
	spl_t spl;

	spl = splsched();
	waitq_lock(waitq);

	/* clear out startup condition (safe because thread not started yet) */
	thread_lock(thread);
	assert(!thread->started);
	assert((thread->state & (TH_WAIT | TH_UNINT)) == (TH_WAIT | TH_UNINT));
	thread->state &= ~(TH_WAIT | TH_UNINT);
	thread_unlock(thread);

	/* assert wait interruptibly forever */
	wait_result = waitq_assert_wait64_locked(waitq, CAST_EVENT64_T(event),
	    interruptible,
	    TIMEOUT_URGENCY_SYS_NORMAL,
	    TIMEOUT_WAIT_FOREVER,
	    TIMEOUT_NO_LEEWAY,
	    thread);
	assert(wait_result == THREAD_WAITING);

	/* mark thread started while we still hold the waitq lock */
	thread_lock(thread);
	thread->started = TRUE;
	thread_unlock(thread);

	waitq_unlock(waitq);
	splx(spl);
}

void
thread_start(
	thread_t                        thread)
{
	clear_wait(thread, THREAD_AWAKENED);
	thread->started = TRUE;
}

kern_return_t
thread_get_state_to_user(
	thread_t                thread,
	int                                             flavor,
	thread_state_t                  state,                  /* pointer to OUT array */
	mach_msg_type_number_t  *state_count)   /*IN/OUT*/
{
	return thread_get_state_internal(thread, flavor, state, state_count, TRUE);
}

kern_return_t
thread_suspend(thread_t thread)
{
	kern_return_t result = KERN_SUCCESS;

	if (thread == THREAD_NULL || thread->task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_mtx_lock(thread);

	if (thread->active) {
		if (thread->user_stop_count++ == 0) {
			thread_hold(thread);
		}
	} else {
		result = KERN_TERMINATED;
	}

	thread_mtx_unlock(thread);

	if (thread != current_thread() && result == KERN_SUCCESS) {
		thread_wait(thread, FALSE);
#ifdef __DARLING__
		// it died instead of stopping (see thread_wait()): answer as XNU does for a thread that is no longer active,
		// so a collector skips it, where a success sent it on to thread_get_state() of a dead thread.
		if (__atomic_load_n(&dtape_thread_for_xnu_thread(thread)->suspension_dying, __ATOMIC_ACQUIRE)) {
			result = KERN_TERMINATED;
		}
#endif
	}

	return result;
}

kern_return_t
thread_resume(thread_t thread)
{
	kern_return_t result = KERN_SUCCESS;

	if (thread == THREAD_NULL || thread->task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	thread_mtx_lock(thread);

	if (thread->active) {
		if (thread->user_stop_count > 0) {
			if (--thread->user_stop_count == 0) {
				thread_release(thread);
			}
		} else {
			result = KERN_FAILURE;
		}
	} else {
		result = KERN_TERMINATED;
	}

	thread_mtx_unlock(thread);

	return result;
}

// </copied>

// <copied from="xnu://7195.141.2/bsd/uxkern/ux_exception.c">

/*
 * Translate Mach exceptions to UNIX signals.
 *
 * ux_exception translates a mach exception, code and subcode to
 * a signal.  Calls machine_exception (machine dependent)
 * to attempt translation first.
 */
#ifdef __DARLING__
int
#else
static int
#endif
ux_exception(int                        exception,
    mach_exception_code_t      code,
    mach_exception_subcode_t   subcode)
{
	int machine_signal = 0;

#ifndef __DARLING__
	/* Try machine-dependent translation first. */
	if ((machine_signal = machine_exception(exception, code, subcode)) != 0) {
		return machine_signal;
	}
#endif

	switch (exception) {
	case EXC_BAD_ACCESS:
		if (code == KERN_INVALID_ADDRESS) {
			return SIGSEGV;
		} else {
			return SIGBUS;
		}

	case EXC_BAD_INSTRUCTION:
		return SIGILL;

	case EXC_ARITHMETIC:
		return SIGFPE;

#ifndef __DARLING__
	case EXC_EMULATION:
		return SIGEMT;
#endif

	case EXC_SOFTWARE:
		switch (code) {
		case EXC_UNIX_BAD_SYSCALL:
			return SIGSYS;
		case EXC_UNIX_BAD_PIPE:
			return SIGPIPE;
		case EXC_UNIX_ABORT:
			return SIGABRT;
		case EXC_SOFT_SIGNAL:
			return SIGKILL;
		}
		break;

	case EXC_BREAKPOINT:
		return SIGTRAP;
	}

	return 0;
}

// </copied>
