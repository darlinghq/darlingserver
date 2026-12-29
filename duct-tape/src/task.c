#include "darlingserver/rpc.h"
#include "mach/kern_return.h"
#include "mach/task_info.h"
#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/thread.h>
#include <darlingserver/duct-tape/memory.h>
#include <darlingserver/duct-tape/psynch.h>
#include <darlingserver/duct-tape/hooks.internal.h>
#include <darlingserver/duct-tape/log.h>
#include <darlingserver/duct-tape/mach_sq.h>

#include <kern/task.h>
#include <kern/ipc_tt.h>
#include <kern/policy_internal.h>
#include <ipc/ipc_importance.h>
#include <kern/restartable.h>
#include <kern/sync_sema.h>
#include <mach/mach_traps.h>
#include <mach/mach_port.h>
#include <mach/task_server.h>
#include <mach/task_special_ports.h>
#include <ipc/ipc_hash.h>
#include <ipc/ipc_object.h>
#include <ipc/ipc_space.h>

#include <sys/proc_internal.h>

#include <kern/clock.h>
#include <kern/ledger.h>
#include <bank/bank_internal.h>
#include <sys/persona.h>

#include <stdlib.h>
#include <string.h>

// As many as fit into the largest port-action block that posix_spawn() takes.
#define DTAPE_SPAWN_EXCEPTION_ACTIONS_MAX 682

struct dtape_spawn_exception_action {
	exception_mask_t mask;
	ipc_port_t port;
	exception_behavior_t behavior;
	thread_state_flavor_t flavor;
};

struct dtape_spawn_port_actions {
	bool set_bootstrap;
	ipc_port_t bootstrap;
	ipc_port_t* registered;
	uint32_t registered_count;
	struct dtape_spawn_exception_action* exceptions;
	uint32_t exception_count;
};

static bool dtape_spawn_copy_port(uint32_t name, ipc_port_t* port) {
	*port = IP_NULL;
	if (name == MACH_PORT_NULL) {
		return true;
	}
	if (name == MACH_PORT_DEAD) {
		*port = IP_DEAD;
		return true;
	}

	ipc_object_t object;
	if (ipc_object_copyin(current_space(), name, MACH_MSG_TYPE_COPY_SEND, &object, 0, NULL,
	    IPC_OBJECT_COPYIN_FLAGS_SOFT_FAIL_IMMOVABLE_SEND) != KERN_SUCCESS) {
		return false;
	}
	if (object == IO_DEAD) {
		/* COPY_SEND on an existing dead name succeeds with this sentinel. */
		*port = IP_DEAD;
		return true;
	}
	if (!IO_VALID(object)) {
		return false;
	}

	ipc_port_t right = ip_object_to_port(object);
	// Spawn stashes a send right. The receive right retains its own guard.
	if (right->ip_immovable_send) {
		ipc_port_release_send(right);
		return false;
	}
	*port = right;
	return true;
}

static void dtape_spawn_release_port(ipc_port_t port) {
	if (IP_VALID(port)) {
		ipc_port_release_send(port);
	}
}

void dtape_spawn_port_actions_destroy(dtape_spawn_port_actions_t* actions) {
	if (!actions) {
		return;
	}
	dtape_spawn_release_port(actions->bootstrap);
	if (actions->registered) {
		for (uint32_t i = 0; i < actions->registered_count; i++) {
			dtape_spawn_release_port(actions->registered[i]);
		}
		kfree(actions->registered, actions->registered_count * sizeof(ipc_port_t));
	}
	for (uint32_t i = 0; i < actions->exception_count; i++) {
		dtape_spawn_release_port(actions->exceptions[i].port);
	}
	free(actions->exceptions);
	free(actions);
}

int dtape_spawn_port_actions_add_exception(dtape_spawn_port_actions_t* actions, uint32_t mask, uint32_t name,
		int32_t behavior, int32_t flavor) {
	if (actions->exception_count == DTAPE_SPAWN_EXCEPTION_ACTIONS_MAX) {
		return -EINVAL;
	}
	struct dtape_spawn_exception_action* exceptions = realloc(actions->exceptions,
		(actions->exception_count + 1) * sizeof(*exceptions));
	if (!exceptions) {
		return -ENOMEM;
	}
	actions->exceptions = exceptions;
	struct dtape_spawn_exception_action* action = &exceptions[actions->exception_count];
	if (!dtape_spawn_copy_port(name, &action->port)) {
		return -EINVAL;
	}
	action->mask = mask;
	action->behavior = behavior;
	action->flavor = flavor;
	actions->exception_count++;
	return 0;
}

int dtape_spawn_port_actions_prepare(const uint32_t* names, uint32_t bootstrap_count,
		uint32_t registered_count, dtape_spawn_port_actions_t** prepared) {
	*prepared = NULL;
	if (registered_count > TASK_PORT_REGISTER_MAX) {
		return -EINVAL;
	}
	dtape_spawn_port_actions_t* actions = calloc(1, sizeof(*actions));
	if (!actions) {
		return -ENOMEM;
	}
	actions->set_bootstrap = bootstrap_count != 0;
	if (registered_count) {
		const size_t bytes = registered_count * sizeof(ipc_port_t);
		actions->registered = kalloc(bytes);
		if (!actions->registered) {
			dtape_spawn_port_actions_destroy(actions);
			return -ENOMEM;
		}
		memset(actions->registered, 0, bytes);
		actions->registered_count = registered_count;
	}
	for (uint32_t i = 0; i < bootstrap_count; i++) {
		ipc_port_t port;
		if (!dtape_spawn_copy_port(names[i], &port)) {
			dtape_spawn_port_actions_destroy(actions);
			return -EINVAL;
		}
		dtape_spawn_release_port(actions->bootstrap);
		actions->bootstrap = port;
	}
	for (uint32_t i = 0; i < registered_count; i++) {
		if (!dtape_spawn_copy_port(names[bootstrap_count + i], &actions->registered[i])) {
			dtape_spawn_port_actions_destroy(actions);
			return -EINVAL;
		}
	}
	*prepared = actions;
	return 0;
}

int dtape_spawn_port_actions_apply(dtape_task_t* child, dtape_spawn_port_actions_t* actions) {
	task_t task = &child->xnu_task;
	if (actions->set_bootstrap) {
		kern_return_t result = task_set_special_port(task, TASK_BOOTSTRAP_PORT, actions->bootstrap);
		if (result != KERN_SUCCESS) {
			return result == KERN_FAILURE ? -ESRCH : -EINVAL;
		}
		actions->bootstrap = IP_NULL;
	}
	if (actions->registered_count) {
		kern_return_t result = mach_ports_register(task, actions->registered, actions->registered_count);
		if (result != KERN_SUCCESS) {
			return -EINVAL;
		}
		// The kernel consumed the send rights and the kalloc'd array.
		actions->registered = NULL;
		actions->registered_count = 0;
	}
	for (uint32_t i = 0; i < actions->exception_count; i++) {
		struct dtape_spawn_exception_action* action = &actions->exceptions[i];
		if (task_set_exception_ports(task, action->mask, action->port, action->behavior, action->flavor) != KERN_SUCCESS) {
			return -EINVAL;
		}
		action->port = IP_NULL;
	}
	return 0;
}

struct dtape_proc {
	struct proc proc;
	dtape_task_t* task;
	LIST_ENTRY(dtape_proc) link;
};

static LIST_HEAD(dtape_proc_head, dtape_proc) dtape_proc_list = LIST_HEAD_INITIALIZER(dtape_proc_list);
static dtape_mutex_t dtape_proc_list_lock;

static struct dtape_proc* dtape_proc_for_proc(struct proc* proc) {
	return (struct dtape_proc*)((char*)proc - offsetof(struct dtape_proc, proc));
};

dtape_task_t* dtape_task_for_proc(struct proc* proc) {
	if (!proc) {
		return NULL;
	}
	return dtape_proc_for_proc(proc)->task;
};

struct proc* dtape_proc_find(pid_t pid) {
	struct proc* found = NULL;
	struct dtape_proc* dproc;

	dtape_mutex_lock(&dtape_proc_list_lock);
	LIST_FOREACH(dproc, &dtape_proc_list, link) {
		if (dproc->proc.p_pid == pid) {
			found = &dproc->proc;
			break;
		}
	}
	dtape_mutex_unlock(&dtape_proc_list_lock);

	return found;
};

void dtape_proc_iterate(bool (*cb)(struct proc* proc, void* ctx), void* ctx) {
	struct dtape_proc* dproc;

	dtape_mutex_lock(&dtape_proc_list_lock);
	LIST_FOREACH(dproc, &dtape_proc_list, link) {
		if (!cb(&dproc->proc, ctx)) {
			break;
		}
	}
	dtape_mutex_unlock(&dtape_proc_list_lock);
};

// memory.c (XNU vm_map.c in a real kernel)
extern void vm_map_copy_discard(vm_map_copy_t copy);

task_t kernel_task = NULL;

static uint64_t dtape_next_uniqueid = 1;
static int dtape_next_pidversion;
static ledger_template_t dtape_task_ledger_template;
struct _task_ledger_indices task_ledgers;

void init_task_ledgers(void) {
	memset(&task_ledgers, -1, sizeof(task_ledgers));
	dtape_task_ledger_template = ledger_template_create("Task ledger");
	if (!dtape_task_ledger_template) {
		panic("Could not create task ledger template");
	}

	task_ledgers.cpu_time_billed_to_me = ledger_entry_add(dtape_task_ledger_template, "cpu_time_billed_to_me", "sched", "ns");
	task_ledgers.cpu_time_billed_to_others = ledger_entry_add(dtape_task_ledger_template, "cpu_time_billed_to_others", "sched", "ns");
	task_ledgers.energy_billed_to_me = ledger_entry_add(dtape_task_ledger_template, "energy_billed_to_me", "power", "nj");
	task_ledgers.energy_billed_to_others = ledger_entry_add(dtape_task_ledger_template, "energy_billed_to_others", "power", "nj");
	if (task_ledgers.cpu_time_billed_to_me < 0 || task_ledgers.cpu_time_billed_to_others < 0 ||
		task_ledgers.energy_billed_to_me < 0 || task_ledgers.energy_billed_to_others < 0) {
		panic("Could not create BANK task ledger entries");
	}

	ledger_template_complete(dtape_task_ledger_template);
}

void dtape_task_init(void) {
	dtape_mutex_init(&dtape_proc_list_lock);
	LIST_INIT(&dtape_proc_list);
	init_task_ledgers();

	// this will assign to kernel_task
	dserver_rpc_architecture_t arch = dserver_rpc_architecture_invalid;

#if __x86_64__
	arch = dserver_rpc_architecture_x86_64;
#elif __i386__
	arch = dserver_rpc_architecture_i386;
#elif __aarch64__
	arch = dserver_rpc_architecture_arm64;
#elif __arm__
	arch = dserver_rpc_architecture_arm32;
#else
	#error Unknown architecture
#endif

	if (!dtape_task_create(NULL, 0, NULL, arch)) {
		panic("Failed to create kernel task");
	}
};

// nanoseconds as the mach absolute time unit of the asking task, which reads the result with its own
// mach_timebase_info (see libsystem_kernel): an arm64 task counts ticks of 125/3 ns, the others nanoseconds
uint64_t dtape_current_task_ns_to_mach_units(uint64_t ns) {
	if (dtape_task_for_xnu_task(current_task())->architecture == dserver_rpc_architecture_arm64) {
		return (ns / 125) * 3 + (ns % 125) * 3 / 125;
	}
	return ns;
}

dtape_task_t* dtape_task_create(dtape_task_t* parent_task, uint32_t nsid, void* context, dserver_rpc_architecture_t architecture) {
	if (parent_task == NULL && nsid == 0 && kernel_task) {
		dtape_task_t* task = dtape_task_for_xnu_task(kernel_task);

		// don't acquire an additional reference;
		// the managing Task instance acquires ownership of the kernel task
		//task_reference(kernel_task);

		if (task->context) {
			panic("The kernel task already has a context");
		} else {
			task->context = context;
		}
		return task;
	}

	dtape_task_t* task = malloc(sizeof(dtape_task_t));
	if (!task) {
		return NULL;
	}

	task->context = context;
	task->saved_pid = nsid;
	task->architecture = architecture;
	task->has_sigexc = false;
	libsimple_lock_init(&task->sigexc_stop_lock);
	task->sigexc_stops = 0;
	task->sigexc_stop_signal = 0;
	task->sigexc_stop_unreported = false;
	task->category_role = TASK_UNSPECIFIED;
	task->sq_region = NULL;
	task->guard_violations_logged = 0;
	task->lost_receive_logged = false;
	libsimple_lock_init(&task->debug_state_lock);
	task->debug_state_set = false;
	memset(task->debug_state, 0, sizeof(task->debug_state));
	task->dyld_info_addr = 0;
	task->dyld_info_length = 0;
	task->p_ident.eid = dtape_hooks->task_eternal_id(context);
	dtape_mutex_init(&task->dyld_info_lock);
	dtape_condvar_init(&task->dyld_info_condvar);
	memset(&task->xnu_task, 0, sizeof(task->xnu_task));

	struct dtape_proc* dproc = malloc(sizeof(struct dtape_proc));
	if (!dproc) {
		free(task);
		return NULL;
	}
	memset(dproc, 0, sizeof(*dproc));
	dproc->task = task;
	task->bsd_proc = &dproc->proc;
	task->bsd_proc->p_pid = nsid;
	task->bsd_proc->p_pgrpid = nsid;
	task->bsd_proc->p_uniqueid = __atomic_fetch_add(&dtape_next_uniqueid, 1, __ATOMIC_RELAXED);
	task->bsd_proc->p_idversion = __atomic_add_fetch(&dtape_next_pidversion, 1, __ATOMIC_RELAXED);
	task->bsd_proc->p_csflags = 0;

	if (parent_task && parent_task->bsd_proc && parent_task->bsd_proc->p_pid == nsid) {
		// exec replaces the task of the same process; like XNU, the BSD identity survives exec
		struct proc* old = parent_task->bsd_proc;
		task->bsd_proc->p_ppid = old->p_ppid;
		task->bsd_proc->p_pgrpid = old->p_pgrpid;
		task->bsd_proc->p_uniqueid = old->p_uniqueid;
		task->bsd_proc->p_puniqueid = old->p_puniqueid;
		// so does P_LSIGEXC: whoever traces the process goes on getting its signals as exceptions, starting with the
		// SIGTRAP that reports the exec
		task->has_sigexc = parent_task->has_sigexc;
	} else if (parent_task && parent_task->bsd_proc) {
		task->bsd_proc->p_ppid = parent_task->bsd_proc->p_pid;
		task->bsd_proc->p_puniqueid = parent_task->bsd_proc->p_uniqueid;
		task->bsd_proc->p_pgrpid = parent_task->bsd_proc->p_pgrpid;
	}

	if (architecture == dserver_rpc_architecture_x86_64 || architecture == dserver_rpc_architecture_arm64) {
		task->bsd_proc->p_flag |= P_LP64;
	}

	if (parent_task && parent_task->bsd_proc && parent_task->bsd_proc->p_pid == nsid) {
		task->bsd_proc->p_start = parent_task->bsd_proc->p_start;
	} else {
		clock_sec_t start_sec;
		clock_usec_t start_usec;
		clock_get_system_microtime(&start_sec, &start_usec);
		task->bsd_proc->p_start.tv_sec = start_sec;
		task->bsd_proc->p_start.tv_usec = start_usec;
	}

	task->xnu_task.bsd_info = task->bsd_proc;
	task->xnu_task.ledger = ledger_instantiate(dtape_task_ledger_template, LEDGER_CREATE_ACTIVE_ENTRIES);
	if (task->xnu_task.ledger == LEDGER_NULL) {
		free(dproc);
		free(task);
		return NULL;
	}

	// this next section uses code adapted from XNU's task_create_internal() in osfmk/kern/task.c

	os_ref_init(&task->xnu_task.ref_count, NULL);

	lck_mtx_init(&task->xnu_task.lock, LCK_GRP_NULL, LCK_ATTR_NULL);
	queue_init(&task->xnu_task.threads);

	task->xnu_task.active = true;

	task->xnu_task.map = dtape_vm_map_create(task);
	if (!task->xnu_task.map ||
	    (parent_task && parent_task->bsd_proc->p_pid != nsid &&
	     !dtape_vm_map_inherit_shared_entries(task->xnu_task.map, parent_task->xnu_task.map))) {
		if (task->xnu_task.map) {
			dtape_vm_map_destroy(task->xnu_task.map);
		}
		lck_mtx_destroy(&task->xnu_task.lock, LCK_GRP_NULL);
		ledger_dereference(task->xnu_task.ledger);
		free(dproc);
		free(task);
		return NULL;
	}

	queue_init(&task->xnu_task.semaphore_list);

	ipc_task_init(&task->xnu_task, parent_task ? &parent_task->xnu_task : NULL);

	if (parent_task) {
		task_importance_init_from_parent(&task->xnu_task, &parent_task->xnu_task);
	}

	// this is a hack to force all tasks to have an IPC importance structure associated with them
	// since i'm not sure where it's normally acquired in XNU.
	// (this is necessary ipc_importance_send() needs the task to have a valid `task_imp_base`)
	if (task->xnu_task.task_imp_base == IIT_NULL) {
		ipc_importance_task_t imp = ipc_importance_for_task(&task->xnu_task, false);
		// the new IPC importance structure has 2 references:
		//   * one that the task gets,
		//   * and another one that we (the caller) get
		// we don't actually want a reference; we only want the task to have one.
		ipc_importance_task_release(imp);
	}

	if (parent_task != NULL) {
		task->xnu_task.sec_token = parent_task->xnu_task.sec_token;
		task->xnu_task.audit_token = parent_task->xnu_task.audit_token;
	} else {
		task->xnu_task.sec_token = KERNEL_SECURITY_TOKEN;
		task->xnu_task.audit_token = KERNEL_AUDIT_TOKEN;
	}

	task->xnu_task.audit_token.val[5] = task->saved_pid;
	task->xnu_task.audit_token.val[7] = task->bsd_proc->p_idversion;

	if (architecture == dserver_rpc_architecture_x86_64 || architecture == dserver_rpc_architecture_arm64) {
		task_set_64Bit_addr(&task->xnu_task);
		task_set_64Bit_data(&task->xnu_task);
	} else {
		// the IPC code tells a 32-bit task from a 64-bit one by the size of its map,
		// and lays out out-of-line message descriptors (and their user-space size) to match
		task->xnu_task.map->max_offset = VM_MAX_ADDRESS;
	}

	ipc_task_enable(&task->xnu_task);

	dtape_psynch_task_init(task);

	if (parent_task == NULL && nsid == 0) {
		if (kernel_task) {
			panic("Another kernel task has been created");
		}

		kernel_task = &task->xnu_task;
	}

	dtape_mutex_lock(&dtape_proc_list_lock);
	LIST_INSERT_HEAD(&dtape_proc_list, dproc, link);
	dtape_mutex_unlock(&dtape_proc_list_lock);

	return task;
};

void dtape_task_set_executable_path(dtape_task_t* task, const char* path) {
	struct proc* proc = task->bsd_proc;
	const char* base = path ? path : "";
	const char* slash = strrchr(base, '/');
	size_t baselen;
	size_t commlen;
	size_t namelen;

	if (slash) {
		base = slash + 1;
	}

	baselen = strlen(base);

	commlen = baselen < MAXCOMLEN ? baselen : MAXCOMLEN;
	memcpy(proc->p_comm, base, commlen);
	proc->p_comm[commlen] = '\0';

	namelen = baselen < (2 * MAXCOMLEN) ? baselen : (2 * MAXCOMLEN);
	memcpy(proc->p_name, base, namelen);
	proc->p_name[namelen] = '\0';
};

void dtape_task_set_executable_uuid(dtape_task_t* task, const uint8_t uuid[16]) {
	task_lock(&task->xnu_task);
	memcpy(task->bsd_proc->p_uuid, uuid, sizeof(task->bsd_proc->p_uuid));
	task_unlock(&task->xnu_task);
}

void proc_getexecutableuuid(proc_t proc, unsigned char* uuid, unsigned long size) {
	if (size < sizeof(proc->p_uuid)) {
		return;
	}

	task_t task = &dtape_task_for_proc(proc)->xnu_task;
	task_lock(task);
	memcpy(uuid, proc->p_uuid, sizeof(proc->p_uuid));
	task_unlock(task);
}

int proc_pidversion(proc_t proc) {
	return proc->p_idversion;
}

uint64_t proc_uniqueid(proc_t proc) {
	return proc->p_uniqueid;
}

void dtape_task_get_proc_identifiers(dtape_task_t* task, uint64_t* unique_id,
	uint64_t* parent_unique_id, int32_t* pid_version) {
	proc_t proc = task->bsd_proc;
	*unique_id = proc_uniqueid(proc);
	*parent_unique_id = proc->p_puniqueid;
	*pid_version = proc_pidversion(proc);
}

uint32_t dtape_task_pidversion(dtape_task_t* task) {
	return proc_pidversion(task->bsd_proc);
}

uint32_t proc_persona_id(proc_t proc) {
	return persona_id_from_proc(proc);
}

uint32_t proc_getuid(proc_t proc) {
	int uid;
	dtape_task_uidgid(dtape_task_for_proc(proc), -1, -1, &uid, NULL);
	return uid;
}

uint32_t proc_getgid(proc_t proc) {
	int gid;
	dtape_task_uidgid(dtape_task_for_proc(proc), -1, -1, NULL, &gid);
	return gid;
}

void dtape_task_destroy(dtape_task_t* task) {
	dtape_log_debug("%d: task being destroyed", task->saved_pid);

	dtape_psynch_task_destroy(task);

	// this next section uses code adapted from XNU's task_deallocate() in osfmk/kern/task.c

	task_lock(&task->xnu_task);
	if (task->xnu_task.active) {
		task->xnu_task.active = false;
		ipc_task_disable(&task->xnu_task);
	}
	task_unlock(&task->xnu_task);

	semaphore_destroy_all(&task->xnu_task);

	ipc_space_terminate(task->xnu_task.itk_space);

	dtape_sq_task_destroy(task);

	ipc_task_terminate(&task->xnu_task);
	bank_task_destroy(&task->xnu_task);
	ledger_dereference(task->xnu_task.ledger);

	dtape_map_forget_abandoned_receives(task->xnu_task.map);
	dtape_vm_map_destroy(task->xnu_task.map);

	is_release(task->xnu_task.itk_space);

	lck_mtx_destroy(&task->xnu_task.lock, LCK_GRP_NULL);

	dtape_hooks->task_context_dispose(task->context, task);

	struct dtape_proc* dproc = dtape_proc_for_proc(task->bsd_proc);
	dtape_mutex_lock(&dtape_proc_list_lock);
	LIST_REMOVE(dproc, link);
	dtape_mutex_unlock(&dtape_proc_list_lock);

	free(dproc);
	free(task);
};

void dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid) {
	task_lock(&task->xnu_task);
	if (old_uid) {
		*old_uid = task->xnu_task.audit_token.val[1];
	}
	if (old_gid) {
		*old_gid = task->xnu_task.audit_token.val[2];
	}
	// -1 leaves an id unchanged. other negative values are real ids (e.g. -2 is `nobody`), since uid_t and gid_t are unsigned.
	// A Darling process has one user and one group ID, so they are its effective (1, 2) and its real (3, 4) IDs alike.
	if (new_uid != -1) {
		task->xnu_task.audit_token.val[1] = new_uid;
		task->xnu_task.audit_token.val[3] = new_uid;
	}
	if (new_gid != -1) {
		task->xnu_task.audit_token.val[2] = new_gid;
		task->xnu_task.audit_token.val[4] = new_gid;
	}
	task_unlock(&task->xnu_task);

	if (new_uid != -1 || new_gid != -1) {
		// messages the task queues itself from now on carry the new token
		dtape_sq_task_tokens_changed(task);
	}
};

void dtape_task_retain(dtape_task_t* task) {
	task_reference(&task->xnu_task);
};

void dtape_task_release(dtape_task_t* task) {
	task_deallocate(&task->xnu_task);
};

void dtape_task_dying(dtape_task_t* task) {
	// As XNU's task_terminate_internal() does, tear the IPC space down when the task dies, not when its last
	// reference goes. A dead process's send rights must die with it: while anything else still references the
	// task, its receivers otherwise never get their no-senders notifications. ipc_space_terminate() ignores an
	// already inactive space, so dtape_task_destroy() may run it again.
	task_lock(&task->xnu_task);
	task->xnu_task.active = false;
	ipc_task_disable(&task->xnu_task);
	task_unlock(&task->xnu_task);

	ipc_space_terminate(task->xnu_task.itk_space);
};

void dtape_task_set_dyld_info(dtape_task_t* task, uint64_t address, uint64_t length) {
	dtape_mutex_lock(&task->dyld_info_lock);
	dtape_log_debug("setting dyld info to %llu bytes at %llx", length, address);
	task->dyld_info_addr = address;
	task->dyld_info_length = length;
	dtape_mutex_unlock(&task->dyld_info_lock);
	dtape_condvar_signal(&task->dyld_info_condvar, SIZE_MAX);
};

void dtape_task_inherit_dyld_info(dtape_task_t* task, dtape_task_t* parent_task) {
	// a forked child runs the image its parent runs, with dyld's image information at the same address, and its dyld
	// never starts again to report it; without this, TASK_DYLD_INFO for the child would wait forever.
	// the new task is not visible to anyone else yet. the parent's dyld reported its information before the parent's
	// own code (which is what forks) ran, so it no longer changes.
	task->dyld_info_addr = __atomic_load_n(&parent_task->dyld_info_addr, __ATOMIC_ACQUIRE);
	task->dyld_info_length = __atomic_load_n(&parent_task->dyld_info_length, __ATOMIC_ACQUIRE);
};

void dtape_task_set_sigexc_enabled(dtape_task_t* task, bool enabled) {
	// FIXME: we should probably have a lock for this
	task->has_sigexc = enabled;
	if (!enabled) {
		libsimple_lock_lock(&task->sigexc_stop_lock);
		task->sigexc_stop_unreported = false;
		libsimple_lock_unlock(&task->sigexc_stop_lock);
	}
};

bool dtape_task_sigexc_enabled(dtape_task_t* task) {
	return task->has_sigexc;
};

void dtape_task_sigexc_stop_begin(dtape_task_t* task, int bsd_signal_number) {
	libsimple_lock_lock(&task->sigexc_stop_lock);
	++task->sigexc_stops;
	task->sigexc_stop_signal = bsd_signal_number;
	task->sigexc_stop_unreported = true;
	libsimple_lock_unlock(&task->sigexc_stop_lock);
};

void dtape_task_sigexc_stop_end(dtape_task_t* task, bool keep_report) {
	libsimple_lock_lock(&task->sigexc_stop_lock);
	if (task->sigexc_stops > 0 && --task->sigexc_stops == 0 && !keep_report) {
		task->sigexc_stop_unreported = false;
	}
	libsimple_lock_unlock(&task->sigexc_stop_lock);
};

bool dtape_task_take_sigexc_stop(dtape_task_t* task, int* bsd_signal_number) {
	bool stopped;

	libsimple_lock_lock(&task->sigexc_stop_lock);
	stopped = task->sigexc_stop_unreported;
	if (stopped) {
		task->sigexc_stop_unreported = false;
		*bsd_signal_number = task->sigexc_stop_signal;
	}
	libsimple_lock_unlock(&task->sigexc_stop_lock);
	return stopped;
};

void dtape_task_classic_suspend(dtape_task_t* task) {
	task_suspend_internal(&task->xnu_task);
};

void dtape_task_classic_unsuspend(dtape_task_t* task) {
	task_resume_internal(&task->xnu_task);
};

void dtape_task_classic_report(dtape_task_t* task, int bsd_signal_number) {
	libsimple_lock_lock(&task->sigexc_stop_lock);
	task->sigexc_stop_signal = bsd_signal_number;
	task->sigexc_stop_unreported = true;
	libsimple_lock_unlock(&task->sigexc_stop_lock);
};

void dtape_task_classic_clear_report(dtape_task_t* task) {
	libsimple_lock_lock(&task->sigexc_stop_lock);
	task->sigexc_stop_unreported = false;
	libsimple_lock_unlock(&task->sigexc_stop_lock);
};

bool dtape_task_try_resume(dtape_task_t* task) {
	if (task->xnu_task.user_stop_count) {
		dtape_log_debug("sigexc target task is stopped (%d), resuming", task->xnu_task.user_stop_count);
		return task_resume(&task->xnu_task) == KERN_SUCCESS;
	}
	return false;
};

void task_deallocate(task_t xtask) {
	if (xtask == TASK_NULL) {
		return;
	}

	dtape_task_t* task = dtape_task_for_xnu_task(xtask);
	os_ref_count_t count = os_ref_release(&xtask->ref_count);
	if (count > 0) {
		// IPC importance info might be holding the last reference on the task
		if (count == 1) {
			if (IIT_NULL != task->xnu_task.task_imp_base) {
				ipc_importance_disconnect_task(&task->xnu_task);
			}
		}
		return;
	}
	dtape_task_destroy(task);
};

int pid_from_task(task_t xtask) {
	dtape_task_t* task = dtape_task_for_xnu_task(xtask);
	return task->saved_pid;
};

uint64_t get_task_uniqueid(task_t task) {
	const struct proc* proc = task->bsd_info;
	return proc ? proc->p_uniqueid : UINT64_MAX;
}

int get_task_version(task_t task) {
	const struct proc* proc = task->bsd_info;
	return proc ? proc->p_idversion : INT_MAX;
}

boolean_t task_is_app(task_t task) {
	unsigned int type = task->requested_policy.trp_apptype;
	return type == TASK_APPTYPE_APP_DEFAULT || type == TASK_APPTYPE_APP_TAL;
}

bool task_set_ca_client_wi(task_t task, boolean_t set) {
	task_lock(task);
	bool available = !(task->t_flags & TF_CA_CLIENT_WI);
	if (set) {
		task->t_flags |= TF_CA_CLIENT_WI;
	} else {
		task->t_flags &= ~TF_CA_CLIENT_WI;
	}
	task_unlock(task);
	return !set || available;
}

int proc_get_effective_task_policy(task_t task, int flavor) {
	dtape_stub();
	if (flavor == TASK_POLICY_ROLE) {
		return TASK_UNSPECIFIED;
	} else {
		panic("Unimplemented proc_get_effective_task_policy flavor: %d", flavor);
	}
};

int task_pid(task_t task) {
	return pid_from_task(task);
};

void task_policy_update_complete_unlocked(task_t task, task_pend_token_t pend_token) {
	dtape_stub();
};

void task_port_notify(mach_msg_header_t* msg) {
	dtape_stub();
};

void task_port_with_flavor_notify(mach_msg_header_t* msg) {
	dtape_stub();
};

boolean_t task_suspension_notify(mach_msg_header_t* request_header) {
	dtape_stub();
	return FALSE;
};

void task_update_boost_locked(task_t task, boolean_t boost_active, task_pend_token_t pend_token) {
	dtape_stub();
};

void task_watchport_elem_deallocate(struct task_watchport_elem* watchport_elem) {
	dtape_stub();
};

kern_return_t task_create_suid_cred(task_t task, suid_cred_path_t path, suid_cred_uid_t uid, suid_cred_t* sc_p) {
	// guest-reachable through MIG.
	// No setuid credentials here (guest setuid is emulated through the Uidgid RPC).
	if (task == TASK_NULL || task != current_task()) {
		return KERN_INVALID_ARGUMENT;
	}
	return KERN_NO_ACCESS;
};

kern_return_t task_dyld_process_info_notify_deregister(task_t task, mach_port_name_t rcv_name) {
	// guest-reachable through MIG.
	// Registration is refused (below), so nothing is ever registered.
	if (task == TASK_NULL) {
		return KERN_INVALID_TASK;
	}
	return KERN_INVALID_ARGUMENT;
};

kern_return_t task_dyld_process_info_notify_register(task_t task, ipc_port_t sright) {
	// guest-reachable through MIG.
	// dyld image notifications to another process are not implemented; on failure the MIG server destroys the
	// send right.
	if (task == TASK_NULL) {
		return KERN_INVALID_TASK;
	}
	if (!IP_VALID(sright)) {
		return KERN_INVALID_RIGHT;
	}
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t task_generate_corpse(task_t task, ipc_port_t* corpse_task_port) {
	// guest-reachable through MIG.
	// XNU answers this when corpses are disabled.
	return KERN_NOT_SUPPORTED;
};

kern_return_t task_get_assignment(task_t task, processor_set_t* pset) {
	// guest-reachable through MIG.
	// XNU: every task is in pset0.
	if (task == TASK_NULL) {
		return KERN_FAILURE;
	}
	*pset = &pset0;
	return KERN_SUCCESS;
};

#if __x86_64__ || __i386__
// The task-wide debug state, read as 32-bit or 64-bit as the task is (XNU: machine_task_get_state(), whose
// task_debug starts out cleared)
static void task_debug_state_read(dtape_task_t* dtask, uint64_t dr[8]) {
	libsimple_lock_lock(&dtask->debug_state_lock);
	memcpy(dr, dtask->debug_state, 8 * sizeof(uint64_t));
	libsimple_lock_unlock(&dtask->debug_state_lock);
};

static void debug_state32_from(x86_debug_state32_t* s, const uint64_t dr[8]) {
	s->dr0 = (uint32_t) dr[0]; s->dr1 = (uint32_t) dr[1]; s->dr2 = (uint32_t) dr[2]; s->dr3 = (uint32_t) dr[3];
	s->dr4 = 0; s->dr5 = 0; s->dr6 = (uint32_t) dr[6]; s->dr7 = (uint32_t) dr[7];
};

static void debug_state64_from(x86_debug_state64_t* s, const uint64_t dr[8]) {
	s->dr0 = dr[0]; s->dr1 = dr[1]; s->dr2 = dr[2]; s->dr3 = dr[3];
	s->dr4 = 0; s->dr5 = 0; s->dr6 = dr[6]; s->dr7 = dr[7];
};
#endif

kern_return_t task_get_state(task_t  task, int flavor, thread_state_t state, mach_msg_type_number_t* state_count) {
	// guest-reachable through MIG.
	// XNU (x86 machine_task_get_state): the task-wide debug state new threads inherit (task_set_state()).
	if (task == TASK_NULL || !state || !state_count) {
		return KERN_INVALID_ARGUMENT;
	}
#if __x86_64__ || __i386__
	dtape_task_t* dtask = dtape_task_for_xnu_task(task);
	bool is64 = dtask->architecture == dserver_rpc_architecture_x86_64;
	uint64_t dr[8];
	switch (flavor) {
		case x86_DEBUG_STATE32:
			if (is64 || *state_count != x86_DEBUG_STATE32_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			task_debug_state_read(dtask, dr);
			debug_state32_from((x86_debug_state32_t*) state, dr);
			return KERN_SUCCESS;
		case x86_DEBUG_STATE64:
			if (!is64 || *state_count != x86_DEBUG_STATE64_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			task_debug_state_read(dtask, dr);
			debug_state64_from((x86_debug_state64_t*) state, dr);
			return KERN_SUCCESS;
		case x86_DEBUG_STATE: {
			if (*state_count != x86_DEBUG_STATE_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			x86_debug_state_t* ds = (x86_debug_state_t*)state;
			task_debug_state_read(dtask, dr);
			if (is64) {
				ds->dsh.flavor = x86_DEBUG_STATE64;
				ds->dsh.count = x86_DEBUG_STATE64_COUNT;
				debug_state64_from(&ds->uds.ds64, dr);
			} else {
				ds->dsh.flavor = x86_DEBUG_STATE32;
				ds->dsh.count = x86_DEBUG_STATE32_COUNT;
				debug_state32_from(&ds->uds.ds32, dr);
			}
			return KERN_SUCCESS;
		}
		default:
			return KERN_INVALID_ARGUMENT;
	}
#else
	// the x86 debug state exists only on an Intel host
	(void)flavor;
	return KERN_INVALID_ARGUMENT;
#endif
};

#ifndef TASK_BASIC_INFO_64_2
// <mach/task_info.h> has the flavor for arm64 only, where it is TASK_BASIC_INFO: a translated arm64 program asks an x86
// server for it
#define TASK_BASIC_INFO_64_2 18
struct task_basic_info_64_2 {
	integer_t suspend_count;
	mach_vm_size_t virtual_size;
	mach_vm_size_t resident_size;
	time_value_t user_time;
	time_value_t system_time;
	policy_t policy;
} __attribute__((packed, aligned(4)));
#define TASK_BASIC_INFO_64_2_COUNT (sizeof(struct task_basic_info_64_2) / sizeof(natural_t))
_Static_assert(TASK_BASIC_INFO_64_2_COUNT == 10, "the size of task_basic_info_64_2");
#endif

kern_return_t task_info(task_t xtask, task_flavor_t flavor, task_info_t task_info_out, mach_msg_type_number_t* task_info_count) {
	if (xtask == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	dtape_task_t* task = dtape_task_for_xnu_task(xtask);

	switch (flavor) {
		case TASK_BASIC_INFO_32:
		case TASK_BASIC_INFO_64:
		case TASK_BASIC_INFO_64_2:
		case MACH_TASK_BASIC_INFO: {
			uint64_t utimeus;
			uint64_t stimeus;
			dtape_memory_info_t mem_info;

			if (!dtape_hooks->task_get_memory_info(task->context, &mem_info)) {
				// the process is gone; XNU rejects queries on inactive tasks the same way
				return KERN_INVALID_ARGUMENT;
			}

			// like on macOS, these are the times of the threads of the task that have terminated;
			// those of the threads that are still there are what thread_info() returns
			{
				dtape_task_cpu_times_t cpu_times;

				if (dtape_hooks->task_get_cpu_times(task->context, &cpu_times)) {
					utimeus = cpu_times.terminated_user_ns / NSEC_PER_USEC;
					stimeus = cpu_times.terminated_system_ns / NSEC_PER_USEC;
				} else {
					utimeus = 0;
					stimeus = 0;
				}
			}

			if (flavor == TASK_BASIC_INFO_32) {
				struct task_basic_info_32* info = (void*)task_info_out;

				if (*task_info_count < TASK_BASIC_INFO_32_COUNT) {
					return KERN_INVALID_ARGUMENT;
				}

				*task_info_count = TASK_BASIC_INFO_32_COUNT;

				info->suspend_count = task->xnu_task.user_stop_count;
				info->virtual_size = mem_info.virtual_size;
				info->resident_size = mem_info.resident_size;
				info->user_time.seconds = utimeus / USEC_PER_SEC;
				info->user_time.microseconds = utimeus % USEC_PER_SEC;
				info->system_time.seconds = stimeus / USEC_PER_SEC;
				info->system_time.microseconds = stimeus % USEC_PER_SEC;
				info->policy = POLICY_TIMESHARE;
			} else if (flavor == TASK_BASIC_INFO_64) {
				struct task_basic_info_64* info = (void*)task_info_out;

				if (*task_info_count < TASK_BASIC_INFO_64_COUNT) {
					return KERN_INVALID_ARGUMENT;
				}

				*task_info_count = TASK_BASIC_INFO_64_COUNT;

				info->suspend_count = task->xnu_task.user_stop_count;
				info->virtual_size = mem_info.virtual_size;
				info->resident_size = mem_info.resident_size;
				info->user_time.seconds = utimeus / USEC_PER_SEC;
				info->user_time.microseconds = utimeus % USEC_PER_SEC;
				info->system_time.seconds = stimeus / USEC_PER_SEC;
				info->system_time.microseconds = stimeus % USEC_PER_SEC;
				info->policy = POLICY_TIMESHARE;
			} else if (flavor == TASK_BASIC_INFO_64_2) {
				struct task_basic_info_64_2* info = (void*)task_info_out;

				if (*task_info_count < TASK_BASIC_INFO_64_2_COUNT) {
					return KERN_INVALID_ARGUMENT;
				}

				*task_info_count = TASK_BASIC_INFO_64_2_COUNT;

				info->suspend_count = task->xnu_task.user_stop_count;
				info->virtual_size = mem_info.virtual_size;
				info->resident_size = mem_info.resident_size;
				info->user_time.seconds = utimeus / USEC_PER_SEC;
				info->user_time.microseconds = utimeus % USEC_PER_SEC;
				info->system_time.seconds = stimeus / USEC_PER_SEC;
				info->system_time.microseconds = stimeus % USEC_PER_SEC;
				info->policy = POLICY_TIMESHARE;
			} else {
				struct mach_task_basic_info* info = (void*)task_info_out;

				if (*task_info_count < MACH_TASK_BASIC_INFO_COUNT) {
					return KERN_INVALID_ARGUMENT;
				}

				*task_info_count = MACH_TASK_BASIC_INFO_COUNT;

				info->suspend_count = task->xnu_task.user_stop_count;
				info->virtual_size = mem_info.virtual_size;
				info->resident_size = mem_info.resident_size;
				info->user_time.seconds = utimeus / USEC_PER_SEC;
				info->user_time.microseconds = utimeus % USEC_PER_SEC;
				info->system_time.seconds = stimeus / USEC_PER_SEC;
				info->system_time.microseconds = stimeus % USEC_PER_SEC;
				info->policy = POLICY_TIMESHARE;
			}

			return KERN_SUCCESS;
		};

		case TASK_THREAD_TIMES_INFO: {
			task_thread_times_info_data_t* info = (task_thread_times_info_data_t*)task_info_out;

			if (*task_info_count < TASK_THREAD_TIMES_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}
			*task_info_count = TASK_THREAD_TIMES_INFO_COUNT;

			// the times of the threads of the task that are still there
			uint64_t utimeus = 0;
			uint64_t stimeus = 0;
			dtape_task_cpu_times_t cpu_times;

			if (dtape_hooks->task_get_cpu_times(task->context, &cpu_times)) {
				utimeus = cpu_times.live_user_ns / NSEC_PER_USEC;
				stimeus = cpu_times.live_system_ns / NSEC_PER_USEC;
			}

			info->user_time.seconds = utimeus / USEC_PER_SEC;
			info->user_time.microseconds = utimeus % USEC_PER_SEC;
			info->system_time.seconds = stimeus / USEC_PER_SEC;
			info->system_time.microseconds = stimeus % USEC_PER_SEC;

			return KERN_SUCCESS;
		};

		case TASK_EXTMOD_INFO: {
			task_extmod_info_t info = (task_extmod_info_t)task_info_out;

			if (*task_info_count < TASK_EXTMOD_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			// The task's UUID is not tracked here (macOS reports the main executable's UUID): it reads as zero.
			memset(info->task_uuid, 0, sizeof(info->task_uuid));
			info->extmod_statistics = xtask->extmod_statistics;
			*task_info_count = TASK_EXTMOD_INFO_COUNT;

			return KERN_SUCCESS;
		};

		case TASK_EVENTS_INFO: {
			task_events_info_t info = (task_events_info_t)task_info_out;
			dtape_task_event_counts_t counts;

			if (*task_info_count < TASK_EVENTS_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			if (!dtape_hooks->task_get_event_counts(task->context, &counts)) {
				// the process is gone; XNU rejects queries on inactive tasks the same way
				return KERN_INVALID_ARGUMENT;
			}

			memset(info, 0, sizeof(*info));

			// the faults, page-ins and context switches are those Linux counts for the process; Linux has
			// no counter of copy-on-write faults or of system calls, so these stay 0
			info->faults = (int32_t)MIN(counts.faults, INT32_MAX);
			info->pageins = (int32_t)MIN(counts.pageins, INT32_MAX);
			info->messages_sent = task->xnu_task.messages_sent;
			info->messages_received = task->xnu_task.messages_received;
			info->csw = (int32_t)MIN(counts.context_switches, INT32_MAX);

			*task_info_count = TASK_EVENTS_INFO_COUNT;
			return KERN_SUCCESS;
		};

		case TASK_POWER_INFO: {
			task_power_info_t info = (task_power_info_t)task_info_out;
			dtape_task_cpu_times_t cpu_times;

			if (*task_info_count < TASK_POWER_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			memset(info, 0, sizeof(*info));

			// the CPU time of all threads of the task, in the units of mach_absolute_time() of the task: an arm64
			// task counts ticks of 125/3 ns (libsystem_kernel reports that timebase), the others nanoseconds (see dtape_current_task_ns_to_mach_units);
			// Linux does not count wakeups from idle or timer wakeups the way macOS does, they stay 0
			if (dtape_hooks->task_get_cpu_times(task->context, &cpu_times)) {
				info->total_user = dtape_current_task_ns_to_mach_units(cpu_times.terminated_user_ns + cpu_times.live_user_ns);
				info->total_system = dtape_current_task_ns_to_mach_units(cpu_times.terminated_system_ns + cpu_times.live_system_ns);
			}

			*task_info_count = TASK_POWER_INFO_COUNT;
			return KERN_SUCCESS;
		};

		case TASK_KERNELMEMORY_INFO: {
			task_kernelmemory_info_t info = (task_kernelmemory_info_t)task_info_out;

			if (*task_info_count < TASK_KERNELMEMORY_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			// there is no kernel memory that is allocated on behalf of a task: the server's memory is not
			// accounted per task, and what Linux allocates for a process can not be told apart
			memset(info, 0, sizeof(*info));

			*task_info_count = TASK_KERNELMEMORY_INFO_COUNT;
			return KERN_SUCCESS;
		};

		case TASK_DYLD_INFO: {
			task_dyld_info_t info = (task_dyld_info_t)task_info_out;

			/*
			* We added the format field to TASK_DYLD_INFO output.  For
			* temporary backward compatibility, accept the fact that
			* clients may ask for the old version - distinquished by the
			* size of the expected result structure.
			*/
#define TASK_LEGACY_DYLD_INFO_COUNT \
			offsetof(struct task_dyld_info, all_image_info_format)/sizeof(natural_t)

			if (*task_info_count < TASK_LEGACY_DYLD_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			// DARLING:
			// This call may block, waiting for Darling to provide this information
			// shortly after startup.

			dtape_log_debug("going to read dyld info for task %p (%d)", task, task->saved_pid);

			dtape_mutex_lock(&task->dyld_info_lock);

			while (task->dyld_info_addr == 0 && task->dyld_info_length == 0) {
				dtape_log_debug("going to wait for dyld info for task %p (%d)", task, task->saved_pid);
				dtape_condvar_wait(&task->dyld_info_condvar, &task->dyld_info_lock);
				dtape_log_debug("awoken from dyld info wait for task %p (%d)", task, task->saved_pid);
			}

			info->all_image_info_addr = task->dyld_info_addr;
			info->all_image_info_size = task->dyld_info_length;

			dtape_mutex_unlock(&task->dyld_info_lock);

			dtape_log_debug("got dyld info for task %p (%d): %llu bytes at %llx", task, task->saved_pid, info->all_image_info_addr, info->all_image_info_size);

			/* only set format on output for those expecting it */
			if (*task_info_count >= TASK_DYLD_INFO_COUNT) {
				info->all_image_info_format = task_has_64Bit_addr(xtask) ? TASK_DYLD_ALL_IMAGE_INFO_64 : TASK_DYLD_ALL_IMAGE_INFO_32 ;
				*task_info_count = TASK_DYLD_INFO_COUNT;
			} else {
				*task_info_count = TASK_LEGACY_DYLD_INFO_COUNT;
			}

			return KERN_SUCCESS;
		};

		case TASK_AUDIT_TOKEN: {
			audit_token_t   *audit_token_p;

			if (*task_info_count < TASK_AUDIT_TOKEN_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			audit_token_p = (audit_token_t *) task_info_out;
			*audit_token_p = task->xnu_task.audit_token;
			*task_info_count = TASK_AUDIT_TOKEN_COUNT;

			return KERN_SUCCESS;
		};

		case TASK_VM_INFO:
		// the purgeable memory fields of both flavors are 0 (see below)
		case TASK_VM_INFO_PURGEABLE: {
			task_vm_info_t info = (task_vm_info_t)task_info_out;
			mach_msg_type_number_t orig_info_count = *task_info_count;

			if (orig_info_count < TASK_VM_INFO_REV0_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			memset(info, 0, orig_info_count * sizeof(natural_t));

			dtape_memory_info_t meminfo;
			if (!dtape_hooks->task_get_memory_info(task->context, &meminfo)) {
				// the process is gone; XNU rejects queries on inactive tasks the same way
				return KERN_INVALID_ARGUMENT;
			}

			info->page_size = meminfo.page_size;
			info->resident_size = meminfo.resident_size;
			info->resident_size_peak = meminfo.resident_size_peak;
			info->virtual_size = meminfo.virtual_size;

			// The breakdown follows Mach's meaning of the fields; the sources are the Rss*/VmSwap
			// counters of /proc/<pid>/status (see Process::memoryInfo()). There is no compressor,
			// so `compressed` stays 0 and swapped-out pages count towards the footprint instead.
			// The other fields (device, reusable, purgeable_*, the per-tag ledgers) have no Linux
			// counterpart and are 0.
			info->internal = meminfo.internal_size;
			info->external = meminfo.external_size;

			*task_info_count = TASK_VM_INFO_REV0_COUNT;

			if (orig_info_count >= TASK_VM_INFO_REV1_COUNT) {

				*task_info_count = TASK_VM_INFO_REV1_COUNT;

				// only revisions the caller's buffer has room for are filled
				info->phys_footprint = meminfo.phys_footprint;

				if (orig_info_count >= TASK_VM_INFO_REV2_COUNT) {

					*task_info_count = TASK_VM_INFO_REV2_COUNT;

					if (orig_info_count >= TASK_VM_INFO_REV3_COUNT) {

						*task_info_count = TASK_VM_INFO_REV3_COUNT;
						info->ledger_phys_footprint_peak = (int64_t)meminfo.phys_footprint_peak;

						if (orig_info_count >= TASK_VM_INFO_REV4_COUNT) {

							*task_info_count = TASK_VM_INFO_REV4_COUNT;

							if (orig_info_count >= TASK_VM_INFO_REV5_COUNT) {
								*task_info_count = TASK_VM_INFO_REV5_COUNT;
							}
						}
					}
				}
			}

			return KERN_SUCCESS;
		};

		case TASK_FLAGS_INFO: {
			task_flags_info_t info = (task_flags_info_t)task_info_out;
			mach_msg_type_number_t orig_info_count = *task_info_count;

			if (orig_info_count < TASK_FLAGS_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			info->flags = 0;

			if (task->architecture == dserver_rpc_architecture_x86_64 || task->architecture == dserver_rpc_architecture_arm64) {
				info->flags = TF_LP64 | TF_64B_DATA;
			}

			return KERN_SUCCESS;
		};

		default:
			// the flavor is guest-controlled: reject it as XNU does, never abort the server
			dtape_log_debug("%s: unsupported flavor %u", __FUNCTION__, flavor);
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t task_inspect(task_inspect_t task_insp, task_inspect_flavor_t flavor, task_inspect_info_t info_out, mach_msg_type_number_t* size_in_out) {
	dtape_stub_safe();
	return KERN_FAILURE;
};

bool task_is_driver(task_t task) {
	dtape_stub_safe();
	return false;
};

kern_return_t task_map_corpse_info(task_t task, task_t corpse_task, vm_address_t* kcd_addr_begin, uint32_t* kcd_size) {
	// guest-reachable through MIG.
	// There are no corpses (task_generate_corpse() fails), so corpse_task never is one.
	return KERN_INVALID_ARGUMENT;
};

kern_return_t task_map_corpse_info_64(task_t task, task_t corpse_task, mach_vm_address_t* kcd_addr_begin, mach_vm_size_t* kcd_size) {
	// guest-reachable through MIG.
	// There are no corpses (task_generate_corpse() fails), so corpse_task never is one.
	return KERN_INVALID_ARGUMENT;
};

void task_name_deallocate(task_name_t task_name) {
	return task_deallocate((task_t)task_name);
};

// Task scheduling policies are not enforced: the server does not schedule guest processes, so only the
// state a guest can observe through task_policy_get() is kept. That is the category role (set through
// task_policy_set()); every other flavour reads back as its default (nothing requested, nothing suppressed).
kern_return_t task_policy_get(task_t xtask, task_policy_flavor_t flavor, task_policy_t policy_info, mach_msg_type_number_t* count, boolean_t* get_default) {
	if (xtask == TASK_NULL || xtask == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	dtape_task_t* task = dtape_task_for_xnu_task(xtask);

	switch (flavor) {
		case TASK_CATEGORY_POLICY: {
			task_category_policy_t info = (task_category_policy_t)policy_info;

			if (*count < TASK_CATEGORY_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			info->role = *get_default ? TASK_UNSPECIFIED : task->category_role;
			*count = TASK_CATEGORY_POLICY_COUNT;
			return KERN_SUCCESS;
		};

		case TASK_BASE_QOS_POLICY:
		case TASK_OVERRIDE_QOS_POLICY: {
			task_qos_policy_t info = (task_qos_policy_t)policy_info;

			if (*count < TASK_QOS_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			info->task_latency_qos_tier = LATENCY_QOS_TIER_UNSPECIFIED;
			info->task_throughput_qos_tier = THROUGHPUT_QOS_TIER_UNSPECIFIED;
			*count = TASK_QOS_POLICY_COUNT;
			return KERN_SUCCESS;
		};

		case TASK_POLICY_STATE: {
			if (*count < TASK_POLICY_STATE_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			// macOS restricts this flavour to privileged callers; there is nothing to protect here
			memset(policy_info, 0, TASK_POLICY_STATE_COUNT * sizeof(integer_t));
			*count = TASK_POLICY_STATE_COUNT;
			return KERN_SUCCESS;
		};

		case TASK_SUPPRESSION_POLICY: {
			task_suppression_policy_t info = (task_suppression_policy_t)policy_info;

			if (*count < TASK_SUPPRESSION_POLICY_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			memset(info, 0, sizeof(*info));
			info->timer_throttle = LATENCY_QOS_TIER_UNSPECIFIED;
			*count = TASK_SUPPRESSION_POLICY_COUNT;
			return KERN_SUCCESS;
		};

		default:
			// includes TASK_BASE_LATENCY_QOS_POLICY and TASK_BASE_THROUGHPUT_QOS_POLICY, which are settable only
			return KERN_INVALID_ARGUMENT;
	}
};

void task_policy_get_deallocate(task_policy_get_t task_policy_get) {
	return task_deallocate((task_t)task_policy_get);
};

kern_return_t task_policy_set(task_t xtask, task_policy_flavor_t flavor, task_policy_t policy_info, mach_msg_type_number_t count) {
	if (xtask == TASK_NULL || xtask == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	if (flavor != TASK_CATEGORY_POLICY) {
		// the other flavours are accepted but not acted upon
		dtape_stub_safe();
		return KERN_SUCCESS;
	}

	if (count < TASK_CATEGORY_POLICY_COUNT) {
		return KERN_INVALID_ARGUMENT;
	}

	task_role_t role = ((task_category_policy_t)policy_info)->role;

	switch (role) {
		case TASK_FOREGROUND_APPLICATION:
		case TASK_BACKGROUND_APPLICATION:
		case TASK_DEFAULT_APPLICATION:
		case TASK_CONTROL_APPLICATION:
		case TASK_GRAPHICS_SERVER:
			dtape_task_for_xnu_task(xtask)->category_role = role;
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

void task_policy_set_deallocate(task_policy_set_t task_policy_set) {
	return task_deallocate((task_t)task_policy_set);
};

kern_return_t task_purgable_info(task_t task, task_purgable_info_t* stats) {
	// guest-reachable through MIG.
	// Nothing is purgeable here: every queue is empty (XNU fills them from vm_purgeable_stats()).
	if (task == TASK_NULL || stats == NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	memset(stats, 0, sizeof(*stats));
	return KERN_SUCCESS;
};

kern_return_t task_register_dyld_image_infos(task_t task, dyld_kernel_image_info_array_t infos_copy, mach_msg_type_number_t infos_len) {
	// guest-reachable through MIG.
	// XNU with kdebug tracing off: the out-of-line copy is consumed and dropped.
	if (!infos_copy) {
		return KERN_INVALID_ADDRESS;
	}
	vm_map_copy_discard((vm_map_copy_t)infos_copy);
	return KERN_SUCCESS;
};

kern_return_t task_register_dyld_shared_cache_image_info(task_t task, dyld_kernel_image_info_t cache_img, boolean_t no_cache, boolean_t private_cache) {
	// guest-reachable through MIG.
	// XNU only traces it (kdebug).
	if (task == TASK_NULL || task != current_task()) {
		return KERN_INVALID_TASK;
	}
	return KERN_SUCCESS;
};

// Restartable ranges are accepted but not acted upon: darlingserver does not see a thread being
// preempted or interrupted, so it never moves one back to a range's recovery address.
// task_restartable_ranges_synchronize therefore has nothing to wait for.
kern_return_t task_restartable_ranges_register(task_t task, task_restartable_range_t* ranges, mach_msg_type_number_t count) {
	// guest-reachable through MIG.
	// Accepted (with XNU's checks) but not enforced; a thread interrupted
	// inside a range is not sent to its recovery address. Same as before for every caller that got this far.
	if (task != current_task()) {
		return KERN_FAILURE;
	}
	if (count == 0) {
		return KERN_INVALID_ARGUMENT;
	}
	for (mach_msg_type_number_t i = 0; i < count; i++) {
		if (ranges[i].length > TASK_RESTARTABLE_OFFSET_MAX || ranges[i].recovery_offs > TASK_RESTARTABLE_OFFSET_MAX || ranges[i].flags) {
			return KERN_INVALID_ARGUMENT;
		}
		if (ranges[i].location + ranges[i].length < ranges[i].location) {
			return KERN_INVALID_ARGUMENT;
		}
	}
	dtape_stub_safe("not enforced");
	return KERN_SUCCESS;
};

kern_return_t task_restartable_ranges_synchronize(task_t task) {
	// guest-reachable through MIG.
	// See task_restartable_ranges_register.
	if (task != current_task()) {
		return KERN_FAILURE;
	}
	return KERN_SUCCESS;
};

kern_return_t task_set_exc_guard_behavior(task_t task, task_exc_guard_behavior_t behavior) {
	if (task == TASK_NULL) {
		return KERN_INVALID_TASK;
	}
	if (behavior & ~TASK_EXC_GUARD_ALL) {
		return KERN_INVALID_VALUE;
	}
	task->task_exc_guard = behavior;
	return KERN_SUCCESS;
};

kern_return_t task_set_info(task_t task, task_flavor_t flavor, task_info_t task_info_in, mach_msg_type_number_t task_info_count) {
	// guest-reachable through MIG.
	// XNU: no flavor is settable (TASK_TRACE_MEMORY_INFO is KERN_NOT_SUPPORTED with CONFIG_ATM).
	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	return flavor == TASK_TRACE_MEMORY_INFO ? KERN_NOT_SUPPORTED : KERN_INVALID_ARGUMENT;
};

kern_return_t task_set_phys_footprint_limit(task_t task, int new_limit_mb, int* old_limit_mb) {
	// memorystatus is not implemented here, so mirror XNU's !CONFIG_MEMORYSTATUS stub (xnu task.c:6949-6957)
	return KERN_FAILURE;
};

kern_return_t task_set_state(task_t task, int flavor, thread_state_t state, mach_msg_type_number_t state_count) {
	// guest-reachable through MIG.
	// XNU (x86 machine_task_set_state): only the debug state, which threads created afterwards start with
	// (dtape_thread_inherit_debug_state()); the task's existing threads keep theirs.
	if (task == TASK_NULL || !state) {
		return KERN_INVALID_ARGUMENT;
	}
#if __x86_64__ || __i386__
	dtape_task_t* dtask = dtape_task_for_xnu_task(task);
	bool is64 = dtask->architecture == dserver_rpc_architecture_x86_64;
	uint64_t dr[8];

	if (flavor == x86_DEBUG_STATE) {
		if (state_count != x86_DEBUG_STATE_COUNT) {
			return KERN_INVALID_ARGUMENT;
		}
		x86_debug_state_t* ds = (x86_debug_state_t*) state;
		if (is64 && ds->dsh.flavor == x86_DEBUG_STATE64 && ds->dsh.count == x86_DEBUG_STATE64_COUNT) {
			flavor = x86_DEBUG_STATE64;
			state_count = x86_DEBUG_STATE64_COUNT;
			state = (thread_state_t) &ds->uds.ds64;
		} else if (!is64 && ds->dsh.flavor == x86_DEBUG_STATE32 && ds->dsh.count == x86_DEBUG_STATE32_COUNT) {
			flavor = x86_DEBUG_STATE32;
			state_count = x86_DEBUG_STATE32_COUNT;
			state = (thread_state_t) &ds->uds.ds32;
		} else {
			return KERN_INVALID_ARGUMENT;
		}
	}

	if (flavor == x86_DEBUG_STATE32) {
		if (is64 || state_count != x86_DEBUG_STATE32_COUNT) {
			return KERN_INVALID_ARGUMENT;
		}
		const x86_debug_state32_t* s = (const x86_debug_state32_t*) state;
		uint64_t from[8] = { s->dr0, s->dr1, s->dr2, s->dr3, s->dr4, s->dr5, s->dr6, s->dr7 };
		memcpy(dr, from, sizeof(dr));
	} else if (flavor == x86_DEBUG_STATE64) {
		if (!is64 || state_count != x86_DEBUG_STATE64_COUNT) {
			return KERN_INVALID_ARGUMENT;
		}
		const x86_debug_state64_t* s = (const x86_debug_state64_t*) state;
		uint64_t from[8] = { s->dr0, s->dr1, s->dr2, s->dr3, s->dr4, s->dr5, s->dr6, s->dr7 };
		memcpy(dr, from, sizeof(dr));
	} else {
		return KERN_INVALID_ARGUMENT;
	}

	if (!dtape_debug_state_validate(dr, is64)) {
		return KERN_INVALID_ARGUMENT;
	}

	libsimple_lock_lock(&dtask->debug_state_lock);
	memcpy(dtask->debug_state, dr, sizeof(dr));
	dtask->debug_state_set = true;
	libsimple_lock_unlock(&dtask->debug_state_lock);
	return KERN_SUCCESS;
#else
	// the x86 debug state exists only on an Intel host
	(void)flavor;
	(void)state_count;
	return KERN_INVALID_ARGUMENT;
#endif
};

void task_suspension_token_deallocate(task_suspension_token_t token) {
	//; task_resume2() (and the task_suspend2 MIG routine) reached it. As XNU: these are task references.
	task_deallocate((task_t)token);
};

kern_return_t task_terminate(task_t task) {
	// guest-reachable through MIG.
	// XNU refuses BSD tasks (all of them here); a process is ended with kill().
	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	return KERN_FAILURE;
};

kern_return_t task_unregister_dyld_image_infos(task_t task, dyld_kernel_image_info_array_t infos_copy, mach_msg_type_number_t infos_len) {
	// guest-reachable through MIG.
	// XNU with kdebug tracing off: the out-of-line copy is consumed and dropped.
	if (!infos_copy) {
		return KERN_INVALID_ADDRESS;
	}
	vm_map_copy_discard((vm_map_copy_t)infos_copy);
	return KERN_SUCCESS;
};

static kern_return_t task_for_pid_internal(mach_port_name_t target_tport, int pid, uintptr_t t, mach_task_flavor_t flavor) {
	kern_return_t kr = KERN_FAILURE;
	task_t receiving_task = TASK_NULL;
	dtape_task_t* looked_up_task = NULL;
	ipc_port_t right = IPC_PORT_NULL;
	mach_port_name_t out_name = MACH_PORT_NULL;
	dtape_task_port_flavor_t hook_flavor;

	receiving_task = port_name_to_task(target_tport);
	if (receiving_task == TASK_NULL) {
		goto out;
	}

	// never the kernel task's control, read or inspect port (pid 0): its map is the server's own memory. As on macOS,
	// where task_for_pid(0) fails even for root; root gets its name port there, which serves info calls only, and so
	// does this one (convert_task_name_to_port, below)
	if (pid == 0 && flavor != TASK_FLAVOR_NAME) {
		goto out;
	}

	looked_up_task = dtape_hooks->task_lookup(pid, true, true);
	if (!looked_up_task) {
		goto out;
	}

	switch (flavor) {
	case TASK_FLAVOR_NAME:
		hook_flavor = dtape_task_port_flavor_name;
		break;
	case TASK_FLAVOR_READ:
		hook_flavor = dtape_task_port_flavor_read;
		break;
	case TASK_FLAVOR_INSPECT:
		hook_flavor = dtape_task_port_flavor_inspect;
		break;
	default:
		hook_flavor = dtape_task_port_flavor_control;
		break;
	}

	// the server decides, according to the code signing policy of the target
	if (!dtape_hooks->task_port_allowed(dtape_task_for_xnu_task(current_task())->context, looked_up_task->context, hook_flavor)) {
		goto out;
	}

	switch (flavor) {
	case TASK_FLAVOR_NAME:
		right = convert_task_name_to_port(&looked_up_task->xnu_task);
		break;
	case TASK_FLAVOR_READ:
		right = convert_task_read_to_port(&looked_up_task->xnu_task);
		break;
	case TASK_FLAVOR_INSPECT:
		right = convert_task_inspect_to_port(&looked_up_task->xnu_task);
		break;
	default:
		if (&looked_up_task->xnu_task == current_task()) {
			right = convert_task_to_port_pinned(&looked_up_task->xnu_task);
		} else {
			right = convert_task_to_port(&looked_up_task->xnu_task);
		}
		break;
	}

	// consumed by convert_task{,_name,_read,_inspect}_to_port{,_pinned}
	looked_up_task = NULL;

	if (right == IPC_PORT_NULL) {
		goto out;
	}

	out_name = ipc_port_copyout_send(right, receiving_task->itk_space);

	// consumed by ipc_port_copyout_send
	right = IPC_PORT_NULL;

	if (!MACH_PORT_VALID(out_name)) {
		goto out;
	}

	if (copyout(&out_name, t, sizeof(out_name))) {
		goto out;
	}

	// consumed by copyout
	out_name = MACH_PORT_NULL;

	kr = KERN_SUCCESS;

out:
	if (MACH_PORT_VALID(out_name)) {
		mach_port_deallocate(receiving_task->itk_space, out_name);
	}
	if (right != IPC_PORT_NULL) {
		ipc_port_release_send(right);
	}
	if (looked_up_task) {
		dtape_task_release(looked_up_task);
	}
	if (receiving_task != TASK_NULL) {
		task_deallocate(receiving_task);
	}
	return kr;
};

kern_return_t task_for_pid(struct task_for_pid_args* args) {
	return task_for_pid_internal(args->target_tport, args->pid, args->t, TASK_FLAVOR_CONTROL);
};

kern_return_t task_name_for_pid(struct task_name_for_pid_args* args) {
	return task_for_pid_internal(args->target_tport, args->pid, args->t, TASK_FLAVOR_NAME);
};

int dtape_task_read_for_pid(uint32_t target_tport, int32_t pid, uint64_t t) {
	return task_for_pid_internal(target_tport, pid, t, TASK_FLAVOR_READ);
};

int dtape_task_inspect_for_pid(uint32_t target_tport, int32_t pid, uint64_t t) {
	return task_for_pid_internal(target_tport, pid, t, TASK_FLAVOR_INSPECT);
};

kern_return_t pid_for_task(struct pid_for_task_args* args) {
	kern_return_t kr = KERN_FAILURE;
	task_t converted_task = TASK_NULL;
	int pid = -1;

	converted_task = port_name_to_task_name(args->t);
	if (converted_task == TASK_NULL) {
		goto out;
	}

	pid = task_pid(converted_task);

	if (pid < 0) {
		goto out;
	}

	if (copyout(&pid, args->pid, sizeof(pid))) {
		goto out;
	}

	kr = KERN_SUCCESS;

out:
	if (converted_task != TASK_NULL) {
		task_deallocate(converted_task);
	}
	return kr;
};

boolean_t task_is_exec_copy(task_t task) {
	dtape_stub_safe();
	return FALSE;
};

void task_wait_locked(task_t task, boolean_t until_not_runnable) {
	// this was stubbed in the LKM, so it should be safe to stub here
	dtape_stub_safe();
};

//
// for task_ident.c
//

proc_t proc_find_ident(struct proc_ident const *i) {
	dtape_task_t* task = dtape_hooks->task_lookup_eternal(i->eid, true);
	return task ? task->bsd_proc : NULL;
};

int proc_rele(proc_t p) {
	dtape_task_release(dtape_task_for_proc(p));
	return 0;
};

task_t proc_task(proc_t p) {
	return &dtape_task_for_proc(p)->xnu_task;
};

struct proc_ident proc_ident(proc_t p) {
	return dtape_task_for_proc(p)->p_ident;
};

//
// end for task_ident.c
//

// <copied from="xnu://7195.141.2/osfmk/kern/task_policy.c">

/*
 * Check if this task should donate importance.
 *
 * May be called without taking the task lock. In that case, donor status can change
 * so you must check only once for each donation event.
 */
boolean_t
task_is_importance_donor(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_donor(task->task_imp_base);
}

/*
 *      task_policy
 *
 *	Set scheduling policy and parameters, both base and limit, for
 *	the given task. Policy must be a policy which is enabled for the
 *	processor set. Change contained threads if requested.
 */
kern_return_t
task_policy(
	__unused task_t                 task,
	__unused policy_t                       policy_id,
	__unused policy_base_t          base,
	__unused mach_msg_type_number_t count,
	__unused boolean_t                      set_limit,
	__unused boolean_t                      change)
{
	return KERN_FAILURE;
}

/*
 * Query the status of the task's donor mark.
 */
boolean_t
task_is_marked_importance_donor(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_marked_donor(task->task_imp_base);
}

/*
 * Query the status of the task's live donor and donor mark.
 */
boolean_t
task_is_marked_live_importance_donor(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_marked_live_donor(task->task_imp_base);
}

/*
 * Query the task's receiver mark.
 */
boolean_t
task_is_marked_importance_receiver(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_marked_receiver(task->task_imp_base);
}

/*
 * This routine may be called without holding task lock
 * since the value of de-nap receiver can never be unset.
 */
boolean_t
task_is_importance_denap_receiver(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_denap_receiver(task->task_imp_base);
}

/*
 * Query the task's de-nap receiver mark.
 */
boolean_t
task_is_marked_importance_denap_receiver(task_t task)
{
	if (task->task_imp_base == IIT_NULL) {
		return FALSE;
	}
	return ipc_importance_task_is_marked_denap_receiver(task->task_imp_base);
}

void
task_importance_init_from_parent(task_t new_task, task_t parent_task)
{
#if IMPORTANCE_INHERITANCE
	ipc_importance_task_t new_task_imp = IIT_NULL;

	new_task->task_imp_base = NULL;
	if (!parent_task) {
		return;
	}

	if (task_is_marked_importance_donor(parent_task)) {
		new_task_imp = ipc_importance_for_task(new_task, FALSE);
		assert(IIT_NULL != new_task_imp);
		ipc_importance_task_mark_donor(new_task_imp, TRUE);
	}
	if (task_is_marked_live_importance_donor(parent_task)) {
		if (IIT_NULL == new_task_imp) {
			new_task_imp = ipc_importance_for_task(new_task, FALSE);
		}
		assert(IIT_NULL != new_task_imp);
		ipc_importance_task_mark_live_donor(new_task_imp, TRUE);
	}
	/* Do not inherit 'receiver' on fork, vfexec or true spawn */
	if (task_is_exec_copy(new_task) &&
	    task_is_marked_importance_receiver(parent_task)) {
		if (IIT_NULL == new_task_imp) {
			new_task_imp = ipc_importance_for_task(new_task, FALSE);
		}
		assert(IIT_NULL != new_task_imp);
		ipc_importance_task_mark_receiver(new_task_imp, TRUE);
	}
	if (task_is_marked_importance_denap_receiver(parent_task)) {
		if (IIT_NULL == new_task_imp) {
			new_task_imp = ipc_importance_for_task(new_task, FALSE);
		}
		assert(IIT_NULL != new_task_imp);
		ipc_importance_task_mark_denap_receiver(new_task_imp, TRUE);
	}
	if (IIT_NULL != new_task_imp) {
		assert(new_task->task_imp_base == new_task_imp);
		ipc_importance_task_release(new_task_imp);
	}
#endif /* IMPORTANCE_INHERITANCE */
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/task.c">

boolean_t
task_get_filter_msg_flag(
	task_t task)
{
	uint32_t flags = 0;

	if (!task) {
		return false;
	}

	flags = os_atomic_load(&task->t_flags, relaxed);
	return (flags & TF_FILTER_MSG) ? TRUE : FALSE;
}

/*
 *	task_assign:
 *
 *	Change the assigned processor set for the task
 */
kern_return_t
task_assign(
	__unused task_t         task,
	__unused processor_set_t        new_pset,
	__unused boolean_t      assign_threads)
{
	return KERN_FAILURE;
}

/*
 *	task_assign_default:
 *
 *	Version of task_assign to assign to default processor set.
 */
kern_return_t
task_assign_default(
	task_t          task,
	boolean_t       assign_threads)
{
	return task_assign(task, &pset0, assign_threads);
}

kern_return_t
task_create(
	task_t                          parent_task,
	__unused ledger_port_array_t    ledger_ports,
	__unused mach_msg_type_number_t num_ledger_ports,
	__unused boolean_t              inherit_memory,
	__unused task_t                 *child_task)    /* OUT */
{
	if (parent_task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	/*
	 * No longer supported: too many calls assume that a task has a valid
	 * process attached.
	 */
	return KERN_FAILURE;
}

kern_return_t
task_get_dyld_image_infos(__unused task_t task,
    __unused dyld_kernel_image_info_array_t * dyld_images,
    __unused mach_msg_type_number_t * dyld_imagesCnt)
{
	return KERN_NOT_SUPPORTED;
}

kern_return_t
task_get_exc_guard_behavior(
	task_t task,
	task_exc_guard_behavior_t *behaviorp)
{
	if (task == TASK_NULL) {
		return KERN_INVALID_TASK;
	}
	*behaviorp = task->task_exc_guard;
	return KERN_SUCCESS;
}

/* Placeholders for the task set/get voucher interfaces */
kern_return_t
task_get_mach_voucher(
	task_t                  task,
	mach_voucher_selector_t __unused which,
	ipc_voucher_t           *voucher)
{
	if (TASK_NULL == task) {
		return KERN_INVALID_TASK;
	}

	*voucher = NULL;
	return KERN_SUCCESS;
}

kern_return_t
task_set_mach_voucher(
	task_t                  task,
	ipc_voucher_t           __unused voucher)
{
	if (TASK_NULL == task) {
		return KERN_INVALID_TASK;
	}

	return KERN_SUCCESS;
}

kern_return_t
task_swap_mach_voucher(
	__unused task_t         task,
	__unused ipc_voucher_t  new_voucher,
	ipc_voucher_t          *in_out_old_voucher)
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

/*
 *	task_inspect_deallocate:
 *
 *	Drop a task inspection reference.
 */
void
task_inspect_deallocate(
	task_inspect_t          task_inspect)
{
	return task_deallocate((task_t)task_inspect);
}

kern_return_t
task_register_dyld_set_dyld_state(__unused task_t task,
    __unused uint8_t dyld_state)
{
	return KERN_NOT_SUPPORTED;
}

kern_return_t
task_register_dyld_get_process_state(__unused task_t task,
    __unused dyld_kernel_process_info_t * dyld_process_state)
{
	return KERN_NOT_SUPPORTED;
}

/*
 *	task_set_policy
 *
 *	Set scheduling policy and parameters, both base and limit, for
 *	the given task. Policy can be any policy implemented by the
 *	processor set, whether enabled or not. Change contained threads
 *	if requested.
 */
kern_return_t
task_set_policy(
	__unused task_t                 task,
	__unused processor_set_t                pset,
	__unused policy_t                       policy_id,
	__unused policy_base_t          base,
	__unused mach_msg_type_number_t base_count,
	__unused policy_limit_t         limit,
	__unused mach_msg_type_number_t limit_count,
	__unused boolean_t                      change)
{
	return KERN_FAILURE;
}

kern_return_t
task_set_ras_pc(
	__unused task_t task,
	__unused vm_offset_t    pc,
	__unused vm_offset_t    endpc)
{
	return KERN_FAILURE;
}

/*
 * This routine finds a thread in a task by its unique id
 * Returns a referenced thread or THREAD_NULL if the thread was not found
 *
 * TODO: This is super inefficient - it's an O(threads in task) list walk!
 *       We should make a tid hash, or transition all tid clients to thread ports
 *
 * Precondition: No locks held (will take task lock)
 */
thread_t
task_findtid(task_t task, uint64_t tid)
{
	thread_t self           = current_thread();
	thread_t found_thread   = THREAD_NULL;
	thread_t iter_thread    = THREAD_NULL;

	/* Short-circuit the lookup if we're looking up ourselves */
	if (tid == self->thread_id || tid == TID_NULL) {
		assert(self->task == task);

		thread_reference(self);

		return self;
	}

	task_lock(task);

	queue_iterate(&task->threads, iter_thread, thread_t, task_threads) {
		if (iter_thread->thread_id == tid) {
			found_thread = iter_thread;
			thread_reference(found_thread);
			break;
		}
	}

	task_unlock(task);

	return found_thread;
}

/*
 * task_info_from_user
 *
 * When calling task_info from user space,
 * this function will be executed as mig server side
 * instead of calling directly into task_info.
 * This gives the possibility to perform more security
 * checks on task_port.
 *
 * In the case of TASK_DYLD_INFO, we require the more
 * privileged task_read_port not the less-privileged task_name_port.
 *
 */
kern_return_t
task_info_from_user(
	mach_port_t             task_port,
	task_flavor_t           flavor,
	task_info_t             task_info_out,
	mach_msg_type_number_t  *task_info_count)
{
	task_t task;
	kern_return_t ret;

	if (flavor == TASK_DYLD_INFO) {
		task = convert_port_to_task_read(task_port);
	} else {
		task = convert_port_to_task_name(task_port);
	}

	ret = task_info(task, flavor, task_info_out, task_info_count);

	task_deallocate(task);

	return ret;
}

static kern_return_t
task_threads_internal(
	task_t                      task,
	thread_act_array_t         *threads_out,
	mach_msg_type_number_t     *count,
	mach_thread_flavor_t        flavor)
{
	mach_msg_type_number_t  actual;
	thread_t                                *thread_list;
	thread_t                                thread;
	vm_size_t                               size, size_needed;
	void                                    *addr;
	unsigned int                    i, j;

	size = 0; addr = NULL;

	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	assert(flavor <= THREAD_FLAVOR_INSPECT);

	for (;;) {
		task_lock(task);
		if (!task->active) {
			task_unlock(task);

			if (size != 0) {
				kfree(addr, size);
			}

			return KERN_FAILURE;
		}

		actual = task->thread_count;

		/* do we have the memory we need? */
		size_needed = actual * sizeof(mach_port_t);
		if (size_needed <= size) {
			break;
		}

		/* unlock the task and allocate more memory */
		task_unlock(task);

		if (size != 0) {
			kfree(addr, size);
		}

		assert(size_needed > 0);
		size = size_needed;

		addr = kalloc(size);
		if (addr == 0) {
			return KERN_RESOURCE_SHORTAGE;
		}
	}

	/* OK, have memory and the task is locked & active */
	thread_list = (thread_t *)addr;

	i = j = 0;

	for (thread = (thread_t)queue_first(&task->threads); i < actual;
	    ++i, thread = (thread_t)queue_next(&thread->task_threads)) {
		thread_reference_internal(thread);
		thread_list[j++] = thread;
	}

	assert(queue_end(&task->threads, (queue_entry_t)thread));

	actual = j;
	size_needed = actual * sizeof(mach_port_t);

	/* can unlock task now that we've got the thread refs */
	task_unlock(task);

	if (actual == 0) {
		/* no threads, so return null pointer and deallocate memory */

		*threads_out = NULL;
		*count = 0;

		if (size != 0) {
			kfree(addr, size);
		}
	} else {
		/* if we allocated too much, must copy */

		if (size_needed < size) {
			void *newaddr;

			newaddr = kalloc(size_needed);
			if (newaddr == 0) {
				for (i = 0; i < actual; ++i) {
					thread_deallocate(thread_list[i]);
				}
				kfree(addr, size);
				return KERN_RESOURCE_SHORTAGE;
			}

			bcopy(addr, newaddr, size_needed);
			kfree(addr, size);
			thread_list = (thread_t *)newaddr;
		}

		*threads_out = thread_list;
		*count = actual;

		/* do the conversion that Mig should handle */

		switch (flavor) {
		case THREAD_FLAVOR_CONTROL:
			if (task == current_task()) {
				for (i = 0; i < actual; ++i) {
					((ipc_port_t *) thread_list)[i] = convert_thread_to_port_pinned(thread_list[i]);
				}
			} else {
				for (i = 0; i < actual; ++i) {
					((ipc_port_t *) thread_list)[i] = convert_thread_to_port(thread_list[i]);
				}
			}
			break;
		case THREAD_FLAVOR_READ:
			for (i = 0; i < actual; ++i) {
				((ipc_port_t *) thread_list)[i] = convert_thread_read_to_port(thread_list[i]);
			}
			break;
		case THREAD_FLAVOR_INSPECT:
			for (i = 0; i < actual; ++i) {
				((ipc_port_t *) thread_list)[i] = convert_thread_inspect_to_port(thread_list[i]);
			}
			break;
		}
	}

	return KERN_SUCCESS;
}

kern_return_t
task_threads_from_user(
	mach_port_t                 port,
	thread_act_array_t         *threads_out,
	mach_msg_type_number_t     *count)
{
	ipc_kobject_type_t kotype;
	kern_return_t kr;

	task_t task = convert_port_to_task_check_type(port, &kotype, TASK_FLAVOR_INSPECT, FALSE);

	if (task == TASK_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	switch (kotype) {
	case IKOT_TASK_CONTROL:
		kr = task_threads_internal(task, threads_out, count, THREAD_FLAVOR_CONTROL);
		break;
	case IKOT_TASK_READ:
		kr = task_threads_internal(task, threads_out, count, THREAD_FLAVOR_READ);
		break;
	case IKOT_TASK_INSPECT:
		kr = task_threads_internal(task, threads_out, count, THREAD_FLAVOR_INSPECT);
		break;
	default:
		panic("strange kobject type");
		break;
	}

	task_deallocate(task);
	return kr;
}

/*
 *	task_release_locked:
 *
 *	Release a kernel hold on a task.
 *
 *      CONDITIONS: the task is locked and active
 */
void
task_release_locked(
	task_t          task)
{
	thread_t        thread;

	assert(task->active);
	assert(task->suspend_count > 0);

	if (--task->suspend_count > 0) {
		return;
	}

#ifndef __DARLING__
	if (task->bsd_info) {
		workq_proc_resumed(task->bsd_info);
	}
#endif // __DARLING__

	queue_iterate(&task->threads, thread, thread_t, task_threads) {
		thread_mtx_lock(thread);
		thread_release(thread);
		thread_mtx_unlock(thread);
	}
}

/*
 *	task_hold_locked:
 *
 *	Suspend execution of the specified task.
 *	This is a recursive-style suspension of the task, a count of
 *	suspends is maintained.
 *
 *	CONDITIONS: the task is locked and active.
 */
void
task_hold_locked(
	task_t          task)
{
	thread_t        thread;

	assert(task->active);

	if (task->suspend_count++ > 0) {
		return;
	}

#ifndef __DARLING__
	if (task->bsd_info) {
		workq_proc_suspended(task->bsd_info);
	}
#endif // __DARLING__

	/*
	 *	Iterate through all the threads and hold them.
	 */
	queue_iterate(&task->threads, thread, thread_t, task_threads) {
		thread_mtx_lock(thread);
		thread_hold(thread);
		thread_mtx_unlock(thread);
	}
}

#define TASK_HOLD_NORMAL        0
#define TASK_HOLD_PIDSUSPEND    1
#define TASK_HOLD_LEGACY        2
#define TASK_HOLD_LEGACY_ALL    3

static kern_return_t
place_task_hold(
	task_t task,
	int mode)
{
	if (!task->active && !task_is_a_corpse(task)) {
		return KERN_FAILURE;
	}

	/* Return success for corpse task */
	if (task_is_a_corpse(task)) {
		return KERN_SUCCESS;
	}

	KDBG_RELEASE(MACHDBG_CODE(DBG_MACH_IPC, MACH_TASK_SUSPEND),
	    task_pid(task),
	    task->thread_count > 0 ?((thread_t)queue_first(&task->threads))->thread_id : 0,
	    task->user_stop_count, task->user_stop_count + 1);

#if MACH_ASSERT
	current_task()->suspends_outstanding++;
#endif

	if (mode == TASK_HOLD_LEGACY) {
		task->legacy_stop_count++;
	}

	if (task->user_stop_count++ > 0) {
		/*
		 *	If the stop count was positive, the task is
		 *	already stopped and we can exit.
		 */
		return KERN_SUCCESS;
	}

	/*
	 * Put a kernel-level hold on the threads in the task (all
	 * user-level task suspensions added together represent a
	 * single kernel-level hold).  We then wait for the threads
	 * to stop executing user code.
	 */
	task_hold_locked(task);
	task_wait_locked(task, FALSE);

	return KERN_SUCCESS;
}

static kern_return_t
release_task_hold(
	task_t          task,
	int                     mode)
{
	boolean_t release = FALSE;

	if (!task->active && !task_is_a_corpse(task)) {
		return KERN_FAILURE;
	}

	/* Return success for corpse task */
	if (task_is_a_corpse(task)) {
		return KERN_SUCCESS;
	}

	if (mode == TASK_HOLD_PIDSUSPEND) {
		if (task->pidsuspended == FALSE) {
			return KERN_FAILURE;
		}
		task->pidsuspended = FALSE;
	}

	if (task->user_stop_count > (task->pidsuspended ? 1 : 0)) {
		KERNEL_DEBUG_CONSTANT_IST(KDEBUG_TRACE,
		    MACHDBG_CODE(DBG_MACH_IPC, MACH_TASK_RESUME) | DBG_FUNC_NONE,
		    task_pid(task), ((thread_t)queue_first(&task->threads))->thread_id,
		    task->user_stop_count, mode, task->legacy_stop_count);

#if MACH_ASSERT
		/*
		 * This is obviously not robust; if we suspend one task and then resume a different one,
		 * we'll fly under the radar. This is only meant to catch the common case of a crashed
		 * or buggy suspender.
		 */
		current_task()->suspends_outstanding--;
#endif

		if (mode == TASK_HOLD_LEGACY_ALL) {
			if (task->legacy_stop_count >= task->user_stop_count) {
				task->user_stop_count = 0;
				release = TRUE;
			} else {
				task->user_stop_count -= task->legacy_stop_count;
			}
			task->legacy_stop_count = 0;
		} else {
			if (mode == TASK_HOLD_LEGACY && task->legacy_stop_count > 0) {
				task->legacy_stop_count--;
			}
			if (--task->user_stop_count == 0) {
				release = TRUE;
			}
		}
	} else {
		return KERN_FAILURE;
	}

	/*
	 *	Release the task if necessary.
	 */
	if (release) {
		task_release_locked(task);
	}

	return KERN_SUCCESS;
}

/*
 *	task_suspend:
 *
 *	Implement an (old-fashioned) user-level suspension on a task.
 *
 *	Because the user isn't expecting to have to manage a suspension
 *	token, we'll track it for him in the kernel in the form of a naked
 *	send right to the task's resume port.  All such send rights
 *	account for a single suspension against the task (unlike task_suspend2()
 *	where each caller gets a unique suspension count represented by a
 *	unique send-once right).
 *
 * Conditions:
 *      The caller holds a reference to the task
 */
kern_return_t
task_suspend(
	task_t          task)
{
	kern_return_t                   kr;
	mach_port_t                     port;
	mach_port_name_t                name;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	task_lock(task);

	/*
	 * place a legacy hold on the task.
	 */
	kr = place_task_hold(task, TASK_HOLD_LEGACY);
	if (kr != KERN_SUCCESS) {
		task_unlock(task);
		return kr;
	}

	/*
	 * Claim a send right on the task resume port, and request a no-senders
	 * notification on that port (if none outstanding).
	 */
	(void)ipc_kobject_make_send_lazy_alloc_port((ipc_port_t *) &task->itk_resume,
	    (ipc_kobject_t)task, IKOT_TASK_RESUME, IPC_KOBJECT_ALLOC_NONE, true,
	    OS_PTRAUTH_DISCRIMINATOR("task.itk_resume"));
	port = task->itk_resume;
	task_unlock(task);

	/*
	 * Copyout the send right into the calling task's IPC space.  It won't know it is there,
	 * but we'll look it up when calling a traditional resume.  Any IPC operations that
	 * deallocate the send right will auto-release the suspension.
	 */
	if (IP_VALID(port)) {
		kr = ipc_object_copyout(current_space(), ip_to_object(port),
		    MACH_MSG_TYPE_MOVE_SEND, IPC_OBJECT_COPYOUT_FLAGS_NONE,
		    NULL, NULL, &name);
	} else {
		kr = KERN_SUCCESS;
	}
	if (kr != KERN_SUCCESS) {
#ifndef __DARLING__
		printf("warning: %s(%d) failed to copyout suspension "
		    "token for pid %d with error: %d\n",
		    proc_name_address(current_task()->bsd_info),
		    proc_pid(current_task()->bsd_info),
		    task_pid(task), kr);
#endif // __DARLING__
	}

	return kr;
}

/*
 *	task_resume:
 *		Release a user hold on a task.
 *
 * Conditions:
 *		The caller holds a reference to the task
 */
kern_return_t
task_resume(
	task_t  task)
{
	kern_return_t    kr;
	mach_port_name_t resume_port_name;
	ipc_entry_t              resume_port_entry;
	ipc_space_t              space = current_task()->itk_space;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	/* release a legacy task hold */
	task_lock(task);
	kr = release_task_hold(task, TASK_HOLD_LEGACY);
	task_unlock(task);

	is_write_lock(space);
	if (is_active(space) && IP_VALID(task->itk_resume) &&
	    ipc_hash_lookup(space, ip_to_object(task->itk_resume), &resume_port_name, &resume_port_entry) == TRUE) {
		/*
		 * We found a suspension token in the caller's IPC space. Release a send right to indicate that
		 * we are holding one less legacy hold on the task from this caller.  If the release failed,
		 * go ahead and drop all the rights, as someone either already released our holds or the task
		 * is gone.
		 */
		if (kr == KERN_SUCCESS) {
			ipc_right_dealloc(space, resume_port_name, resume_port_entry);
		} else {
			ipc_right_destroy(space, resume_port_name, resume_port_entry, FALSE, 0);
		}
		/* space unlocked */
	} else {
		is_write_unlock(space);
		if (kr == KERN_SUCCESS) {
#ifndef __DARLING__
			printf("warning: %s(%d) performed out-of-band resume on pid %d\n",
			    proc_name_address(current_task()->bsd_info), proc_pid(current_task()->bsd_info),
			    task_pid(task));
#endif // __DARLING__
		}
	}

	return kr;
}

/*
 * Suspend the target task.
 * Making/holding a token/reference/port is the callers responsibility.
 */
kern_return_t
task_suspend_internal(task_t task)
{
	kern_return_t    kr;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	task_lock(task);
	kr = place_task_hold(task, TASK_HOLD_NORMAL);
	task_unlock(task);
	return kr;
}

/*
 * Suspend the target task, and return a suspension token. The token
 * represents a reference on the suspended task.
 */
kern_return_t
task_suspend2(
	task_t                  task,
	task_suspension_token_t *suspend_token)
{
	kern_return_t    kr;

	kr = task_suspend_internal(task);
	if (kr != KERN_SUCCESS) {
		*suspend_token = TASK_NULL;
		return kr;
	}

	/*
	 * Take a reference on the target task and return that to the caller
	 * as a "suspension token," which can be converted into an SO right to
	 * the now-suspended task's resume port.
	 */
	task_reference_internal(task);
	*suspend_token = task;

	return KERN_SUCCESS;
}

/*
 * Resume the task
 * (reference/token/port management is caller's responsibility).
 */
kern_return_t
task_resume_internal(
	task_suspension_token_t         task)
{
	kern_return_t kr;

	if (task == TASK_NULL || task == kernel_task) {
		return KERN_INVALID_ARGUMENT;
	}

	task_lock(task);
	kr = release_task_hold(task, TASK_HOLD_NORMAL);
	task_unlock(task);
	return kr;
}

/*
 * Resume the task using a suspension token. Consumes the token's ref.
 */
kern_return_t
task_resume2(
	task_suspension_token_t         task)
{
	kern_return_t kr;

	kr = task_resume_internal(task);
	task_suspension_token_deallocate(task);

	return kr;
}

/*
 *	task_read_deallocate:
 *
 *	Drop a reference on task read port.
 */
void
task_read_deallocate(
	task_read_t          task_read)
{
	return task_deallocate((task_t)task_read);
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/kern/zalloc.c">

kern_return_t
task_zone_info(
	__unused task_t                                 task,
	__unused mach_zone_name_array_t *namesp,
	__unused mach_msg_type_number_t *namesCntp,
	__unused task_zone_info_array_t *infop,
	__unused mach_msg_type_number_t *infoCntp)
{
	return KERN_FAILURE;
}

// </copied>
