#ifndef _DARLINGSERVER_DUCT_TAPE_H_
#define _DARLINGSERVER_DUCT_TAPE_H_

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <sys/types.h>

#include <libsimple/lock.h>
#include <darlingserver/rpc.internal.h>
#include <darlingserver/rpc-supplement.h>
#include <darlingserver/rpc.h>

#include <darlingserver/duct-tape/types.h>
#include <darlingserver/duct-tape/hooks.h>
#include <darlingserver/duct-tape/csr.h>

#ifdef __cplusplus
extern "C" {
#endif

struct proc;

void dtape_init(const dtape_hooks_t* hooks);
void dtape_init_in_thread(void);
void dtape_deinit(void);

uint32_t dtape_task_self_trap(void);
uint32_t dtape_host_self_trap(void);
uint32_t dtape_thread_self_trap(void);
uint32_t dtape_mach_reply_port(void);
uint32_t dtape_thread_get_special_reply_port(void);
uint32_t dtape_mk_timer_create(void);

DSERVER_DTAPE_DECLS;

typedef void (*dtape_kqchan_mach_port_notification_callback_f)(void* context);

/**
 * The threshold beyond which thread IDs are considered IDs for kernel threads.
 * Thread IDs lower than this value are reserved for userspace threads.
 * Thread IDs greater than or equal to this value are reserved for kernelspace threads.
 *
 * This should NOT be used to differentiate kernelspace threads from userspace ones.
 * This is simply used as a convenient cutoff beyond which we do not expect Linux to actually assign
 * thread IDs within our namespace. In practice, there should be no difference between the way userspace
 * and kernelspace threads are handled in the duct-tape code.
 *
 * This is used as the starting offset for thread IDs for kernelspace threads (which do not have a "real" managed Darling thread backing them).
 */
#define DTAPE_KERNEL_THREAD_ID_THRESHOLD (1ULL << 22)

/**
 * Creates a new duct-tape task. The caller receives a reference on the new task.
 *
 * An @p nsid value of `0` indicates the task being created is the kernel task.
 */
dtape_task_t* dtape_task_create(dtape_task_t* parent_task, uint32_t nsid, void* context, dserver_rpc_architecture_t architecture);
// These run in a microthread. Copy resolves a send right in the current task and preserves literal null/dead names.
// Set consumes a real right on success. A null right clears the child's bootstrap port.
typedef struct dtape_spawn_port_actions dtape_spawn_port_actions_t;
int dtape_spawn_port_actions_prepare(const uint32_t* names, uint32_t bootstrap_count,
	uint32_t registered_count, dtape_spawn_port_actions_t** prepared);
int dtape_spawn_port_actions_add_exception(dtape_spawn_port_actions_t* actions, uint32_t mask, uint32_t name,
	int32_t behavior, int32_t flavor);
int dtape_spawn_port_actions_apply(dtape_task_t* child, dtape_spawn_port_actions_t* actions);
void dtape_spawn_port_actions_destroy(dtape_spawn_port_actions_t* actions);
dtape_thread_t* dtape_thread_create(dtape_task_t* task, uint64_t nsid, void* context);
// arms a new thread with the task-wide debug state (task_set_state), if the task has one
void dtape_thread_inherit_debug_state(dtape_thread_t* thread);

/**
 * Records the shared-memory object mapped at @p address in @p task. The
 * descriptor must cover @p size bytes from offset zero. The task map takes
 * ownership of @p fd, including on failure.
 *
 * Returns zero or an errno value.
 */
int dtape_task_register_shared_memory(dtape_task_t* task, int fd, uint64_t address, uint64_t size);

/**
 * Forgets or trims every registered shared-memory range overlapping the
 * page-aligned half-open range [address, address + size).
 *
 * Returns zero or an errno value.
 */
int dtape_task_unregister_shared_memory(dtape_task_t* task, uint64_t address, uint64_t size);

dtape_kqchan_mach_port_t* dtape_kqchan_mach_port_create(dtape_task_t* owning_task, uint32_t port, uint64_t receive_buffer, uint64_t receive_buffer_size, uint64_t saved_filter_flags, dtape_kqchan_mach_port_notification_callback_f notification_callback, void* context);
dtape_semaphore_t* dtape_semaphore_create(dtape_task_t* owning_task, int initial_value);

/**
 * Creates a fileport for @p fd in @p task and stores the name of the task's new send right to it in @p out_port_name.
 * The fileport takes ownership of @p fd, even on failure. The descriptor is closed when the last send right is gone.
 *
 * Returns `dtape_fileport_result_no_resources` if the port could not be allocated
 * and `dtape_fileport_result_invalid_port` if the right could not be added to the task.
 */
dtape_fileport_result_t dtape_fileport_makeport(dtape_task_t* task, int fd, uint32_t* out_port_name);

/**
 * Internal variant for descriptors carrying an additional service hold.
 * release(context) runs once, even if allocation or publication fails.
 */
dtape_fileport_result_t dtape_fileport_makeport_with_release(dtape_task_t* task, int fd, uint32_t* out_port_name,
    void (*release)(void*), void* context);

/**
 * Stores a new descriptor (a `dup()` of the one held by the fileport named @p port_name in @p task) in @p out_fd.
 * The caller owns the new descriptor. The task's send right is not consumed.
 *
 * Returns `dtape_fileport_result_invalid_port` if @p port_name does not name a send right to a fileport
 * and `dtape_fileport_result_no_resources` if the descriptor could not be duplicated.
 */
dtape_fileport_result_t dtape_fileport_makefd(dtape_task_t* task, uint32_t port_name, int* out_fd);

int dtape_work_interval_ctl(uint32_t operation, uint64_t interval, uint64_t argument, uint64_t length);
int dtape_work_interval_instance(uint32_t phase, uint64_t interval, uint64_t start, uint64_t deadline,
                                uint64_t finish, uint64_t complexity);

void dtape_kqchan_mach_port_destroy(dtape_kqchan_mach_port_t* kqchan);
void dtape_semaphore_destroy(dtape_semaphore_t* semaphore);

void dtape_thread_entering(dtape_thread_t* thread);
void dtape_thread_exiting(dtape_thread_t* thread);
void dtape_thread_set_handles(dtape_thread_t* thread, uintptr_t pthread_handle, uintptr_t dispatch_qaddr);
/** Sets the name that the thread gave itself. @p name is at most 63 characters long. */
void dtape_thread_set_user_name(dtape_thread_t* thread, const char* name);

typedef struct dtape_thread_user_info {
	uint64_t user_time, system_time; // in nanoseconds
	int policy, run_state, current_priority, priority, max_priority;
	char name[64];
} dtape_thread_user_info_t;

/**
 * What proc_pidinfo() reports of the thread.
 *
 * @returns `false` if @p key is not the ID (@p by_id) or the handle of the thread, or if the thread has exited.
 */
bool dtape_thread_user_info(dtape_thread_t* thread, uint64_t key, bool by_id, dtape_thread_user_info_t* out);
/**
 * Returns the handle libpthread registered for the thread, or 0 if it has not registered one yet.
 */
uintptr_t dtape_thread_pthread_handle(dtape_thread_t* thread);
/**
 * Returns the thread corresponding to the given thread port.
 *
 * @warning It is VERY important that the caller ensures the thread cannot die while we're looking it up.
 *          This can be accomplished, for example, by locking the global thread list before the call.
 */
dtape_thread_t* dtape_thread_for_port(uint32_t thread_port);
void* dtape_thread_context(dtape_thread_t* thread);
int dtape_thread_load_state_from_user(dtape_thread_t* thread, dserver_rpc_architecture_t caller_architecture, uintptr_t thread_state_address, uintptr_t float_state_address);
// sets the exception state of the thread's current user state (NULL: none known)
void dtape_thread_set_exception_state(dtape_thread_t* thread, const dtape_exception_state_t* state);
int dtape_thread_save_state_to_user(dtape_thread_t* thread, dserver_rpc_architecture_t caller_architecture, uintptr_t thread_state_address, uintptr_t float_state_address);
void dtape_thread_process_signal(dtape_thread_t* thread, int bsd_signal_number, int linux_signal_number, int code, uintptr_t signal_address);
void dtape_thread_wait_while_user_suspended(dtape_thread_t* thread);
void dtape_thread_retain(dtape_thread_t* thread);
void dtape_thread_release(dtape_thread_t* thread);
void dtape_thread_sigexc_enter(dtape_thread_t* thread, bool transparent);
void dtape_thread_sigexc_exit(dtape_thread_t* thread);
void dtape_thread_sigexc_enter2(dtape_thread_t* thread);
void dtape_thread_dying(dtape_thread_t* thread);
int dtape_thread_pthread_canceled(dtape_thread_t* thread, int action);
bool dtape_thread_pthread_testcancel(dtape_thread_t* thread);
bool dtape_thread_pthread_markcancel(dtape_thread_t* thread, bool* interrupt);
void dtape_thread_returning_to_user(dtape_thread_t* thread);

/**
 * Reads and optionally changes the task's uid and gid. Passing -1 as `new_uid` or `new_gid` leaves that id unchanged;
 * any other value, including other negative ones such as -2 (`nobody`), is stored as the new id.
 */
void dtape_task_uidgid(dtape_task_t* task, int new_uid, int new_gid, int* old_uid, int* old_gid);
void dtape_task_retain(dtape_task_t* task);

/**
 * Gives the task a shared message queue region (see darlingserver/mach-sq.h): `s_map` and `q_map` are the server's
 * read-write mappings of the region's two objects (DSQ_S_SIZE and DSQ_Q_SIZE bytes, zero-filled). From now on, plain
 * receive rights the task creates for itself keep their message queues in the region.
 * Returns false (and takes nothing) if the task already has a region. Otherwise the task owns the mappings and gives
 * them to the sq_region_release hook when it is destroyed.
 */
bool dtape_sq_attach(dtape_task_t* task, void* s_map, void* q_map);
void dtape_task_release(dtape_task_t* task);
void dtape_task_dying(dtape_task_t* task);
void dtape_task_set_dyld_info(dtape_task_t* task, uint64_t address, uint64_t length);
void dtape_task_inherit_dyld_info(dtape_task_t* task, dtape_task_t* parent_task);
void dtape_task_set_sigexc_enabled(dtape_task_t* task, bool enabled);
bool dtape_task_sigexc_enabled(dtape_task_t* task);
void dtape_task_set_executable_path(dtape_task_t* task, const char* path);
void dtape_task_set_executable_uuid(dtape_task_t* task, const uint8_t uuid[16]);
void dtape_task_get_proc_identifiers(dtape_task_t* task, uint64_t* unique_id,
	uint64_t* parent_unique_id, int32_t* pid_version);
uint32_t dtape_task_pidversion(dtape_task_t* task);
bool dtape_task_try_resume(dtape_task_t* task);
/**
 * Whether a thread of the task waits for a debugger to handle a signal exception, or went on because there was no handler
 * for it, and no earlier call reported that.
 * Returns true at most once per stop and sets *bsd_signal_number to the signal.
 */
bool dtape_task_take_sigexc_stop(dtape_task_t* task, int* bsd_signal_number);

// the stop of a classically traced process: its suspension, and the stop that take_sigexc_stop reports
void dtape_task_classic_suspend(dtape_task_t* task);
void dtape_task_classic_unsuspend(dtape_task_t* task);
void dtape_task_classic_report(dtape_task_t* task, int bsd_signal_number);
void dtape_task_classic_clear_report(dtape_task_t* task);

/**
 * Looks up a live process by its PID.
 *
 * Returns NULL if no such process is currently tracked.
 */
struct proc* dtape_proc_find(pid_t pid);

/**
 * Calls @p cb for each live process while holding the process list lock.
 *
 * Iteration stops as soon as @p cb returns false.
 */
void dtape_proc_iterate(bool (*cb)(struct proc* proc, void* ctx), void* ctx);

/**
 * Invoked when a timer armed by an earlier call to the timer_arm hook expires.
 *
 * It is allowed to be invoked spuriously.
 */
void dtape_timer_fired(void);

void dtape_kqchan_mach_port_modify(dtape_kqchan_mach_port_t* kqchan, uint64_t receive_buffer, uint64_t receive_buffer_size, uint64_t saved_filter_flags);
void dtape_kqchan_mach_port_disable_notifications(dtape_kqchan_mach_port_t* kqchan);
bool dtape_kqchan_mach_port_fill(dtape_kqchan_mach_port_t* kqchan, dtape_thread_t* requester, dserver_kqchan_reply_mach_port_read_t* reply, uint64_t default_buffer, uint64_t default_buffer_size, bool stack_data);
bool dtape_kqchan_mach_port_has_events(dtape_kqchan_mach_port_t* kqchan);

void dtape_semaphore_up(dtape_semaphore_t* semaphore);
dtape_semaphore_wait_result_t dtape_semaphore_down(dtape_semaphore_t* semaphore);
bool dtape_semaphore_down_simple(dtape_semaphore_t* semaphore);

/**
 * Makes `host_info()` report @p memory_size bytes of memory; 0 reports the host's memory again.
 */
void dtape_host_set_memory_size(uint64_t memory_size);

uint64_t dtape_debug_task_port_count(dtape_task_t* task);
uint64_t dtape_debug_task_list_ports(dtape_task_t* task, dtape_debug_task_list_ports_iterator_f iterator, void* context);
uint64_t dtape_debug_portset_list_members(dtape_task_t* task, uint32_t portset, dtape_debug_portset_list_members_iterator_f iterator, void* context);
uint64_t dtape_debug_port_list_messages(dtape_task_t* task, uint32_t port, dtape_debug_port_list_messages_iterator_f iterator, void* context);

#ifdef __cplusplus
};
#endif

#endif // _DARLINGSERVER_DUCT_TAPE_H_
