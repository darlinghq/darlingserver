#ifndef _DARLINGSERVER_DUCT_TAPE_TASK_H_
#define _DARLINGSERVER_DUCT_TAPE_TASK_H_

#include <kern/task.h>

#include <darlingserver/rpc.h>
#include <darlingserver/duct-tape/condvar.h>
#include <darlingserver/duct-tape/types.h>

typedef struct dtape_task dtape_task_t;

struct proc;

struct proc_ident {
	dtape_eternal_id_t eid;
};

struct dtape_task {
	void* context;
	uint32_t saved_pid;
	dserver_rpc_architecture_t architecture;
	bool has_sigexc;
	struct proc* bsd_proc;
	uint64_t dyld_info_addr;
	uint64_t dyld_info_length;
	dtape_mutex_t dyld_info_lock;
	dtape_condvar_t dyld_info_condvar;
	struct proc_ident p_ident;
	// role set with task_policy_set(TASK_CATEGORY_POLICY); TASK_UNSPECIFIED until set
	_Atomic int category_role;
	// the task's shared message queue region (see mach_sq.h); NULL until it asks for one
	struct dtape_sq_region* sq_region;
	// the task-wide x86 debug state (task_set_state) that new threads start with, as XNU keeps it in task_debug:
	// dr0..dr7 as for a thread; debug_state_set once one was set
	libsimple_lock_t debug_state_lock;
	bool debug_state_set;
	uint64_t debug_state[8];
	// the signal exceptions (EXC_SOFTWARE with EXC_SOFT_SIGNAL) that threads of the task wait on right now. XNU holds a
	// traced process stopped (SSTOP) while the debugger handles one, and wait4(2) reports that stop once
	// (bsd/kern/kern_sig.c issignal(), bsd/kern/kern_exit.c wait1continue()): `sigexc_stop_unreported` is the inverse of the P_LWAITED
	// bit, set when a stop starts and cleared by dtape_task_take_sigexc_stop(). The stop ends when the debugger replies
	// to the exception; XNU ends it at PT_CONTINUE/PT_THUPDATE (bsd/kern/mach_process.c), a little later. A stop that no
	// handler took is over at once, but stays unreported until wait4(2) asks, PT_CONTINUE takes it, or a detach
	libsimple_lock_t sigexc_stop_lock;
	unsigned sigexc_stops;
	int sigexc_stop_signal;
	bool sigexc_stop_unreported;
	// the kinds of guard violations already logged as warnings for this task (see thread_guard_violation())
	uint64_t guard_violations_logged;
	// whether it was logged that the task lost a message held for a repeated receive (see mach_msg_overwrite_trap())
	bool lost_receive_logged;
	struct task xnu_task;
};

__attribute__((always_inline))
static dtape_task_t* dtape_task_for_xnu_task(task_t xnu_task) {
	if (!xnu_task) {
		return NULL;
	}
	return (dtape_task_t*)((char*)xnu_task - offsetof(dtape_task_t, xnu_task));
};

dtape_task_t* dtape_task_for_proc(struct proc* proc);

void dtape_task_init(void);

// brackets a thread's wait for the debugger's reply to a signal exception (bsd_signal_number: the BSD signal number)
void dtape_task_sigexc_stop_begin(dtape_task_t* task, int bsd_signal_number);
// keep_report: a stop that was not reported yet still can be
void dtape_task_sigexc_stop_end(dtape_task_t* task, bool keep_report);

// nanoseconds as the mach absolute time unit of the asking task (125/3 ns ticks for arm64)
uint64_t dtape_current_task_ns_to_mach_units(uint64_t ns);

#endif // _DARLINGSERVER_DUCT_TAPE_TASK_H_
