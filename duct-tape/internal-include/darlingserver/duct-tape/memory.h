#ifndef _DARLINGSERVER_DUCT_TAPE_MEMORY_H_
#define _DARLINGSERVER_DUCT_TAPE_MEMORY_H_

#include <stdint.h>
#include <stdbool.h>
#include <mach/vm_types.h>
#include <mach/mach_types.h>
#include <mach/message.h>
#include <os/refcnt.h>
#include <sys/tree.h>

#include <darlingserver/duct-tape/locks.h>

struct dtape_task;
struct dtape_thread;

typedef struct dtape_map_shared_descriptor {
	os_refcnt_t refcount;
	int memfd;
	uint64_t size;
	// identity of the memfd (what the host reports for a mapping of it); used to find the
	// descriptor behind an existing mapping. Only valid if `identified`.
	RB_ENTRY(dtape_map_shared_descriptor) identity_link;
	uint64_t device;
	uint64_t inode;
	bool identified;
	// the contents can't change any more (see dtape_copied_range_snapshot())
	bool sealed;
} dtape_map_shared_descriptor_t;

typedef struct dtape_map_shared_entry {
	RB_ENTRY(dtape_map_shared_entry) link;
	uint64_t address;
	uint64_t size;
	uint64_t page_offset;
	dtape_map_shared_descriptor_t* descriptor;
	// tells this entry apart from a later one at the same address
	uint64_t serial;
} dtape_map_shared_entry_t;

typedef RB_HEAD(dtape_map_shared_entry_head, dtape_map_shared_entry) dtape_map_shared_entry_head_t;

#define DTAPE_COPIED_RANGE_COUNT 4

typedef struct dtape_copied_range {
	uint64_t address;
	// 0 if this one is unused
	uint64_t size;
	// the contents, if they are kept for more entries
	dtape_map_shared_descriptor_t* snapshot;
	// how many more copies are made without a snapshot, and how many that is after the contents have changed
	uint32_t copies_until_snapshot;
	uint32_t copies_after_change;
	// the higher, the later it was last used
	uint64_t serial;
} dtape_copied_range_t;

#define DTAPE_RANGE_ORIGIN_COUNT 8

// `size` bytes at `address` were copied from `source` within the task; anything may have happened to either since
typedef struct dtape_range_origin {
	uint64_t address;
	uint64_t source;
	// 0 if this one is unused
	uint64_t size;
} dtape_range_origin_t;

struct _vm_map {
	uint32_t dtape_page_shift;
	uint64_t max_offset;
	os_refcnt_t map_refcnt;
	struct dtape_task* dtape_task;
	dtape_map_shared_entry_head_t shared_entries;
	dtape_mutex_t shared_entry_lock;
	uint64_t shared_entry_serial;
	size_t shared_entry_count;
	// an insert that brings the count to this checks every entry (see dtape_map_insert_shared_entry())
	size_t shared_entry_sweep_at;
	// the large ranges that were last copied into memory entries (see dtape_copied_range_snapshot())
	dtape_mutex_t copied_lock;
	dtape_copied_range_t copied_ranges[DTAPE_COPIED_RANGE_COUNT];
	uint64_t copied_serial;
	// the last large copies within the task, in turn (see dtape_note_range_origin())
	dtape_range_origin_t range_origins[DTAPE_RANGE_ORIGIN_COUNT];
	size_t next_range_origin;
};

typedef struct _vm_map dtape_map_t;

// releases the object kept by mach_make_memory_entry_internal() for the given thread (if any)
void dtape_thread_release_kept_descriptor(struct dtape_thread* thread);

// maps `size` bytes in `map` for the given out-of-line copy or port array (`key`) of the message the current thread
// is receiving, unless already done; the message's copyout takes the region with dtape_thread_take_reserved_region()
kern_return_t dtape_thread_reserve_region(vm_map_t map, const void* key, vm_size_t size);
// returns the region reserved for `key` by the current thread and forgets it, or 0 if there is none
uintptr_t dtape_thread_take_reserved_region(const void* key);
// unmaps (when `map` is given) and forgets the regions the thread reserved but didn't use
void dtape_thread_release_reserved_regions(struct dtape_thread* thread, vm_map_t map);

#define VM_MAP_PAGE_SHIFT(map) ((map) ? (map)->dtape_page_shift : PAGE_SHIFT)

struct vm_map_header {

};

struct vm_map_copy {
	int type;
	uint64_t offset;
	uint64_t size;
	union {
		struct vm_map_header hdr;
		vm_object_t object;
		void* kdata;
	} c_u;
	char dtape_copy_data[];
};

#define cpy_hdr c_u.hdr

#define cpy_object c_u.object
#define cpy_kdata c_u.kdata

#define VM_MAP_COPY_ENTRY_LIST 1
#define VM_MAP_COPY_OBJECT 2
#define VM_MAP_COPY_KERNEL_BUFFER 3

void dtape_memory_init(void);
vm_map_t dtape_vm_map_create(struct dtape_task* task);
bool dtape_vm_map_inherit_shared_entries(vm_map_t map, vm_map_t parent_map);
void dtape_vm_map_destroy(vm_map_t map);

/*
 * map-explicit forms of the kernel copyout helpers.
 *
 * The historical copyout()/copyoutmsg() resolve the destination map from current_map(),
 * which is only correct when the ambient thread is the receiver. The kqchan Mach-port
 * read path runs on a kernelAsync microthread on behalf of a guest thread, so the
 * receive copyout must name the requester's map explicitly. The ambient entrypoints
 * forward current_map() and keep their signatures for all other callers.
 */
int dtape_copyout_on_map(vm_map_t map, const void* kernel_addr, user_addr_t user_addr, vm_size_t nbytes);
int dtape_copyoutmsg_on_map(vm_map_t map, const char* kernel_addr, user_addr_t user_addr, mach_msg_size_t nbytes);

#endif // _DARLINGSERVER_DUCT_TAPE_MEMORY_H_
