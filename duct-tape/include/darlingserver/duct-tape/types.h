#ifndef _DARLINGSERVER_DUCT_TAPE_TYPES_H_
#define _DARLINGSERVER_DUCT_TAPE_TYPES_H_

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct dtape_thread dtape_thread_t;
typedef struct dtape_task dtape_task_t;
typedef struct dtape_kqchan_mach_port dtape_kqchan_mach_port_t;
typedef struct dtape_semaphore dtape_semaphore_t;
typedef uint64_t dtape_eternal_id_t;

// the hardware exception state of a signal frame, as the guest's Linux signal frame has it.
// x86: the faulting address (cr2), the trap number and the error code.
typedef struct dtape_exception_state {
	uint64_t fault_address;
	uint32_t trapno;
	uint32_t err;
} dtape_exception_state_t;

typedef enum dtape_log_level {
	dtape_log_level_debug,
	dtape_log_level_info,
	dtape_log_level_warning,
	dtape_log_level_error,
} dtape_log_level_t;

typedef enum dtape_semaphore_wait_result {
	dtape_semaphore_wait_result_error = -1,
	dtape_semaphore_wait_result_ok = 0,
	dtape_semaphore_wait_result_interrupted = 1,
} dtape_semaphore_wait_result_t;

typedef enum dtape_fileport_result {
	dtape_fileport_result_ok = 0,
	dtape_fileport_result_invalid_port = 1,
	dtape_fileport_result_no_resources = 2,
} dtape_fileport_result_t;

typedef void (*dtape_thread_continuation_callback_f)(void* context);

typedef struct dtape_memory_info {
	uint64_t virtual_size;
	uint64_t resident_size;
	uint64_t page_size;
	uint64_t region_count;
	uint64_t resident_size_peak;
	uint64_t internal_size;
	uint64_t external_size;
	uint64_t swapped_size;
	uint64_t phys_footprint;
	uint64_t phys_footprint_peak;
} dtape_memory_info_t;

// CPU time of the threads of a task, in nanoseconds: of those that are gone, and of those that are still there
typedef struct dtape_task_cpu_times {
	uint64_t terminated_user_ns;
	uint64_t terminated_system_ns;
	uint64_t live_user_ns;
	uint64_t live_system_ns;
} dtape_task_cpu_times_t;

// event counters of a task that Linux keeps
typedef struct dtape_task_event_counts {
	uint64_t faults;
	uint64_t pageins;
	uint64_t context_switches;
} dtape_task_event_counts_t;

typedef enum dtape_memory_protection {
	dtape_memory_protection_none = 0,
	dtape_memory_protection_read = 1 << 0,
	dtape_memory_protection_write = 1 << 1,
	dtape_memory_protection_execute = 1 << 2,
} __attribute__((flag_enum)) dtape_memory_protection_t;

typedef struct dtape_memory_region_info {
	uintptr_t start_address;
	uint64_t page_count;
	uint64_t map_offset;
	// device and inode that back the region; both zero if it is not backed by a file or shared memory object
	uint64_t device;
	uint64_t inode;
	dtape_memory_protection_t protection;
	bool shared;
} dtape_memory_region_info_t;

typedef enum dtape_memory_flags {
	dtape_memory_flag_none = 0,
	dtape_memory_flag_fixed = 1ULL << 0,
	dtape_memory_flag_overwrite = 1ULL << 1,
	dtape_memory_flag_readonly_backing = 1ULL << 2,
	// a file is mapped copy-on-write instead of shared
	dtape_memory_flag_private = 1ULL << 3,
} dtape_memory_flags_t;

#if DSERVER_EXTENDED_DEBUG
	typedef uintptr_t dtape_port_id_t;
	typedef uintptr_t dtape_port_set_id_t;
#endif

typedef enum dtape_thread_state {
	dtape_thread_state_dead,
	dtape_thread_state_running,
	dtape_thread_state_stopped,
	dtape_thread_state_interruptible,
	dtape_thread_state_uninterruptible,
} dtape_thread_state_t;

// One hardware breakpoint or watchpoint of a thread's debug state:
// - x86: one of the four debug registers (dr0..dr3) as dr7 arms it;
// - arm64: one of the 16 breakpoint registers (slots 0..15) or 16 watchpoint registers (slots 16..31) of
//   ARM_DEBUG_STATE64.
#if __aarch64__
#define DTAPE_HW_BREAKPOINT_COUNT 32
#else
#define DTAPE_HW_BREAKPOINT_COUNT 4
#endif

typedef enum dtape_hw_breakpoint_condition {
	// the x86 values are dr7's R/W encodings
	dtape_hw_breakpoint_execute = 0,
	dtape_hw_breakpoint_write = 1,
	dtape_hw_breakpoint_read_write = 3,
	// loads only (an arm64 watchpoint's LSC 01); x86 has no such condition
	dtape_hw_breakpoint_read = 4,
} dtape_hw_breakpoint_condition_t;

typedef struct dtape_hw_breakpoint {
	bool enabled;
	dtape_hw_breakpoint_condition_t condition;
	// the bytes covered:
	// - x86: 1, 2, 4 or 8, starting at `address` rounded down to a multiple of them; 1 for execute;
	// - arm64: 1 to 8 from `address`, all in the doubleword that contains it; 4 for execute (an A64 instruction).
	uint8_t length;
	uint64_t address;
} dtape_hw_breakpoint_t;

typedef struct dtape_load_info {
	uint64_t task_count;
	uint64_t thread_count;
} dtape_load_info_t;

typedef struct dtape_debug_port {
	uint32_t name;
	uint32_t rights;
	uint64_t refs;
	uint64_t messages;
} dtape_debug_port_t;

typedef bool (*dtape_debug_task_list_ports_iterator_f)(void* context, const dtape_debug_port_t* port);
typedef bool (*dtape_debug_portset_list_members_iterator_f)(void* context, const dtape_debug_port_t* port);

typedef struct dtape_debug_message {
	uint32_t sender;
	uint64_t size;
} dtape_debug_message_t;

typedef bool (*dtape_debug_port_list_messages_iterator_f)(void* context, const dtape_debug_message_t* message);

#ifdef __cplusplus
};
#endif

#endif // _DARLINGSERVER_DUCT_TAPE_TYPES_H_
