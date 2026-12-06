#ifndef _DARLINGSERVER_DUCT_TAPE_TASK_H_
#define _DARLINGSERVER_DUCT_TAPE_TASK_H_

#include <kern/task.h>

#include <darlingserver/rpc.h>
#include <darlingserver/duct-tape/condvar.h>
#include <darlingserver/duct-tape/types.h>

typedef struct dtape_task dtape_task_t;

struct proc_ident {
	dtape_eternal_id_t eid;
};

struct dtape_task {
	void* context;
	uint32_t saved_pid;
	dserver_rpc_architecture_t architecture;
	bool has_sigexc;
	void* p_pthhash;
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
	struct task xnu_task;
};

__attribute__((always_inline))
static dtape_task_t* dtape_task_for_xnu_task(task_t xnu_task) {
	if (!xnu_task) {
		return NULL;
	}
	return (dtape_task_t*)((char*)xnu_task - offsetof(dtape_task_t, xnu_task));
};

void dtape_task_init(void);

// nanoseconds as the mach absolute time unit of the asking task (125/3 ns ticks for arm64)
uint64_t dtape_current_task_ns_to_mach_units(uint64_t ns);

#endif // _DARLINGSERVER_DUCT_TAPE_TASK_H_
