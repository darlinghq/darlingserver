#ifndef _DARLINGSERVER_DUCT_TAPE_THREAD_H_
#define _DARLINGSERVER_DUCT_TAPE_THREAD_H_

#include <kern/thread.h>
#include <darlingserver/duct-tape/locks.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/condvar.h>

#include <sys/event.h>

typedef struct dtape_thread dtape_thread_t;

struct dtape_reserved_region {
	// the kernel-side object the region is for: an out-of-line memory copy or an out-of-line port array
	const void* key;
	uintptr_t address;
	size_t size;
};

struct dtape_opaque_ksyn_waitq_element {
	// more than enough for the actual structure (should be a max of 56 bytes)
	char opaque[64];
};

// The Mach ARM64 thread and NEON state layouts are guest ABI, even on an
// x86-64 server. The XNU ARM state headers depend on the build architecture.
#if __aarch64__
typedef arm_thread_state64_t dtape_arm64_thread_state_t;
typedef arm_neon_state64_t dtape_arm64_float_state_t;
typedef arm_debug_state64_t dtape_arm64_debug_state_t;
#else
typedef struct dtape_arm64_thread_state {
	uint64_t x[29];
	uint64_t fp, lr, sp, pc;
	uint32_t cpsr, flags;
} dtape_arm64_thread_state_t;

// ARM_DEBUG_STATE64 (<mach/arm/_structs.h>)
typedef struct dtape_arm64_debug_state {
	uint64_t bvr[16], bcr[16], wvr[16], wcr[16];
	uint64_t mdscr_el1;
} dtape_arm64_debug_state_t;

typedef struct dtape_arm64_float_state {
	_Alignas(16) uint64_t q[32][2];
	uint32_t fpsr, fpcr;
} dtape_arm64_float_state_t;
#endif

// The Mach ppc thread, float and vector state layouts, as words in host byte order.
typedef struct { uint32_t r[40]; } dtape_ppc_thread_state_t;
typedef struct { uint32_t r[66]; } dtape_ppc_float_state_t;
typedef struct { uint32_t r[144]; } dtape_ppc_vector_state_t;

// The Mach x86 thread and FPU state layouts are guest ABI, even on an arm64 server.
#if __x86_64__ || __i386__
typedef x86_thread_state32_t dtape_x86_thread_state32_t;
typedef x86_thread_state64_t dtape_x86_thread_state64_t;
typedef x86_float_state32_t dtape_x86_float_state32_t;
typedef x86_float_state64_t dtape_x86_float_state64_t;
#else
typedef struct { uint32_t r[16]; } dtape_x86_thread_state32_t;
typedef struct { uint64_t r[21]; } dtape_x86_thread_state64_t;
typedef struct { uint32_t r[131]; } dtape_x86_float_state32_t;
typedef struct { uint32_t r[131]; } dtape_x86_float_state64_t;
#endif

typedef struct dtape_thread_user_state {
	LIST_ENTRY(dtape_thread_user_state) link;

	union {
#if __x86_64__ || __i386__
		struct {
			x86_thread_state_t thread_state;
			x86_float_state_t float_state;
		};
#else
		struct {
			union {
				dtape_x86_thread_state32_t ts32;
				dtape_x86_thread_state64_t ts64;
			} x86_thread_state;
			union {
				dtape_x86_float_state32_t fs32;
				dtape_x86_float_state64_t fs64;
			} x86_float_state;
		};
#endif
		struct {
			dtape_arm64_thread_state_t arm_thread_state;
			dtape_arm64_float_state_t arm_float_state;
		};
		struct {
			dtape_ppc_thread_state_t ppc_thread_state;
			dtape_ppc_float_state_t ppc_float_state;
			dtape_ppc_vector_state_t ppc_vector_state;
		};
	};

	// whether the arm64 thread state was set (an S2C interrupt's handler uploads none: it stays zero)
	bool has_thread_state;

	// the exception state of the signal frame, if the guest supplied it
	bool has_exception_state;
	dtape_exception_state_t exception_state;
} dtape_thread_user_state_t;

typedef LIST_HEAD(dtape_thread_user_state_head, dtape_thread_user_state) dtape_thread_user_state_head_t;

struct dtape_thread {
	void* context;
	dtape_mutex_link_t mutex_link;
	const char* name;
	char user_name[MAXTHREADNAMESIZE]; // set by pthread_setname_np()
	uintptr_t pthread_handle;
	uintptr_t dispatch_qaddr;
	struct kevent_ctx_s kevent_ctx;
	dtape_thread_user_state_head_t user_states;
	dtape_thread_user_state_t default_state;
	bool processing_signal;
	bool bank_cpu_sample_valid;

	// a mach_msg send to a kernel object that fails only because a server-to-client call it needed was interrupted
	// is handed back to the sender to be restarted (see ipc_kobject_server()).
	// set by mach_msg_overwrite_trap() around its send and consumed by the first ipc_kobject_server() call
	bool kobject_restart_allowed;
	// set by ipc_kobject_server() when it handed the request back instead of performing it
	bool kobject_restart_requested;
	// set by mach_msg_overwrite_trap() when libsystem_kernel asked to free deallocated OOL memory itself
	// (DSERVER_MACH_SEND_CLIENT_FREES_OOL); consumed by ipc_kmsg_copyin_ool_descriptor()
	bool client_frees_ool;
	// set once a message's OOL copyin succeeded under that mode; thread_syscall_return()/the trap
	// report DSERVER_MACH_MSG_OOL_COPIED_IN so the client can unmap the pages
	bool ool_copied_in;
	// the object of a memory entry whose creation failed after its memory may have been mapped into the task;
	// kept until the thread's next mach_msg send completes, so a restarted request finds it (see mach_make_memory_entry_internal())
	struct dtape_map_shared_descriptor* kept_descriptor;

	// the out-of-line regions of the message this thread is receiving, mapped into its task before the message's
	// copyout starts (see dtape_kmsg_reserve_out_of_line()) and taken by the copyout instead of mapping new ones
	struct dtape_reserved_region* reserved_regions;
	size_t reserved_region_count;
	// set by mach_msg_overwrite_trap() for its receive; consumed by mach_msg_receive_results(),
	// which may then have the call restarted (see there)
	bool receive_restart_allowed;
	// Active Mach message vector receive. A vector with only the message
	// buffer still validates that the queued message has no auxiliary data.
	struct {
		bool enabled;
		bool linear;
		uint64_t address;
		uint32_t capacity;
		uint32_t required;
	} receive_auxiliary;
	// messages this thread had already taken when a signal interrupted mapping their out-of-line memory, newest first.
	// the repeated receive gets its message back (see mach_msg_overwrite_trap())
	struct dtape_held_receive* held_receives;
	// set for a receive the task waits for itself when the port's shared queue is empty (mach_msg_sq_receive);
	// dtape_sq_mqueue_receive() then sets `sq_local_wait_result` instead of leaving the mode
	bool sq_local_wait;
	bool sq_local_wait_result;

	bool waiting_suspended;
	// set (with the thread locked) when thread_unblock() ends a wait, cleared once the woken thread has picked up its
	// wait result. while it is set, the wait has already been completed (e.g. a receive has been handed its message)
	// and must not be turned into an interruption; see dtape_thread_sigexc_enter()
	bool wakeup_pending;
	// set when a signal arrived while `wakeup_pending` was set: the woken call runs on, but the next interruptible wait
	// it starts before it returns is interrupted at once. cleared then, or once the interrupted call is done
	// (dtape_thread_sigexc_enter2())
	bool interrupt_deferred;
	// set when an interrupt of Darling's own machinery (a thread suspension, a server-to-client call) ended the
	// thread's wait: XNU would not have ended it, so a semaphore wait asks the client to wait again
	// (DSERVER_RPC_RESTART; see semaphore_wait_continue()). cleared then, or once the interrupted call is done
	bool wait_restart;
	// held from the TH_WAIT check in thread_block_parameter() until the
	// microthread has been suspended; see thread_block_parameter()
	libsimple_lock_t block_suspend_gate;
	dtape_mutex_t suspension_mutex;
	dtape_condvar_t suspension_condvar;
	// protects suspend_count, `parked_suspended` and `suspension_dying`, and is held from the suspend_count check in
	// dtape_thread_wait_while_user_suspended() until the microthread has been suspended
	libsimple_lock_t suspension_gate;
	// the thread is parked in dtape_thread_wait_while_user_suspended(), and thread_release() has to resume it
	bool parked_suspended;
	// set by dtape_thread_dying(); the thread no longer parks
	bool suspension_dying;

	//
	// uthread stuff for psynch
	//
	struct dtape_opaque_ksyn_waitq_element kwe;
	lck_mtx_t  *uu_mtx;
	uint16_t uu_pri;
	caddr_t uu_wchan;
	int (*uu_continuation)(int);
	const char* uu_wmesg;
	int uu_flag;

	// the x86 debug state kept per thread as XNU keeps it in the PCB (dr0..dr3, dr6, dr7; dr4/dr5 read as 0), for
	// both 32-bit and 64-bit tasks; the breakpoints dr7 enables are armed as perf events (see
	// dtape_thread_set_debug_state()). debug_state_set once one was set: only then does a debug trap update dr6, as
	// XNU updates it only for a thread with a PCB debug state. Zeroed for a fresh thread.
	bool debug_state_set;
	uint64_t debug_state[8];

	// ARM_DEBUG_STATE64 as XNU keeps it per thread (bvr/bcr, wvr/wcr, mdscr_el1), after XNU's masking of the
	// registers; the registers it enables are armed as perf events (thread_set_hw_breakpoints hook). All zero for a
	// thread that has none armed.
	// On an x86 host the arm64 program is translated: MDSCR_EL1.SS goes to the translation in the thread state its
	// signal handler returns with (dtape_thread_save_state_to_user()), and the registers cannot be enabled.
	dtape_arm64_debug_state_t arm_debug_state;

#if __aarch64__
	// MDSCR_EL1.SS: where the stepped instruction can go (arm64-step.c), armed as execute breakpoints while the thread
	// runs user code (step_armed) and remembered until a trap at one of them reports the step
	uint64_t step_targets[2];
	unsigned step_target_count;
	bool step_armed;
#endif

	struct thread xnu_thread;
};

// Checks an x86 debug state (dr0..dr7) as XNU checks it before it accepts it, and fixes it up the same way (dr7's
// reserved bits, dr4 and dr5). is64: for a 64-bit task. Returns false for a state XNU refuses.
bool dtape_debug_state_validate(uint64_t dr[8], bool is64);

// how much room thread_get_state() needs for the state of a flavor of this thread
mach_msg_type_number_t dtape_thread_state_count(thread_t thread, int flavor);

// Sets a thread's debug state, arming the breakpoints it enables. The state must have been validated.
kern_return_t dtape_thread_set_debug_state(dtape_thread_t* thread, const uint64_t dr[8]);

__attribute__((always_inline))
static dtape_thread_t* dtape_thread_for_xnu_thread(thread_t xnu_thread) {
	if (!xnu_thread) {
		return NULL;
	}
	return (dtape_thread_t*)((char*)xnu_thread - offsetof(dtape_thread_t, xnu_thread));
};

/* Use the same capacity and required-size rules in ordinary and shared queues. */
static inline bool dtape_receive_message_too_large(dtape_thread_t* thread, mach_msg_size_t auxiliary_size,
    mach_msg_size_t message_size, mach_msg_size_t trailer_size, mach_msg_size_t capacity)
{
	uint64_t needed = (uint64_t)message_size + trailer_size;
	if (thread != NULL && thread->receive_auxiliary.enabled) {
		thread->receive_auxiliary.required = auxiliary_size;
		if (thread->receive_auxiliary.linear) {
			needed += auxiliary_size;
		} else if (auxiliary_size > thread->receive_auxiliary.capacity) {
			return true;
		}
	}
	return needed > capacity;
}

__attribute__((always_inline))
static dtape_task_t* dtape_task_for_thread(dtape_thread_t* thread) {
	if (!thread) {
		return NULL;
	}
	return dtape_task_for_xnu_task(thread->xnu_thread.task);
};

// gives up the messages held for receives of a thread that is going away
void dtape_thread_abandon_held_receives(dtape_thread_t* thread);
// the map is about to be destroyed: forgets the regions in it that belonged to messages its threads gave up
void dtape_map_forget_abandoned_receives(vm_map_t map);

#endif // _DARLINGSERVER_DUCT_TAPE_THREAD_H_
