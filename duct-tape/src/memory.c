#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape/memory.h>
#include <darlingserver/duct-tape/task.h>
#include <darlingserver/duct-tape/hooks.internal.h>
#include <darlingserver/duct-tape/thread.h>
#include <darlingserver/duct-tape/log.h>

#include <kern/zalloc.h>
#include <kern/kalloc.h>
#include <vm/vm_kern.h>

#include <stdlib.h>
#include <sys/errno.h>

#include <mach_debug/mach_debug.h>

struct zone {
	const char* name;
	vm_size_t size;
};

// stub
struct kalloc_heap KHEAP_DEFAULT[1];
struct kalloc_heap KHEAP_TEMP[1];
// stub
struct kalloc_heap KHEAP_DATA_BUFFERS[1];

// stub
vm_size_t kalloc_max_prerounded = 0;

void* calloc(size_t count, size_t size);
#if defined(__ANDROID__)
static inline void* darling_aligned_alloc(size_t alignment, size_t size) {
	void* ptr = NULL;
	if (alignment < sizeof(void*)) {
		alignment = sizeof(void*);
	}
	if (posix_memalign(&ptr, alignment, size) != 0) {
		return NULL;
	}
	return ptr;
}
#define aligned_alloc darling_aligned_alloc
#else
void* aligned_alloc(size_t alignment, size_t size);
#endif

void* mmap(void* addr, size_t length, int prot, int flags, int fd, long int offset);
int munmap(void* addr, size_t length);
long sysconf(int name);

int memfd_create(const char *name, unsigned int flags);

int close(int fd);
int open(const char* path, int flags, ...);
int ftruncate(int fd, off_t length);
int fcntl(int fd, int cmd, ...);
ssize_t pread(int fd, void *buffer, size_t count, off_t offset);
ssize_t pwrite(int fd, const void *buffer, size_t count, off_t offset);
int snprintf(char* buffer, size_t size, const char* format, ...);

#define LINUX_O_RDONLY 0
#define LINUX_O_CLOEXEC 02000000

#define MAP_ANONYMOUS 0x20
#define MAP_SHARED 0x01
#define MAP_PRIVATE 0x02

#define PROT_NONE 0x0
#define PROT_READ 0x1
#define PROT_WRITE 0x2
#define PROT_EXEC 0x4

#define MAP_FAILED ((void*)-1)

#define _SC_PAGESIZE 30

#define MFD_CLOEXEC 0x1
#define MFD_ALLOW_SEALING 0x2

#define LINUX_F_ADD_SEALS 1033
#define LINUX_F_SEAL_ALL 0xf // SEAL, SHRINK, GROW and WRITE

// Descriptors whose memfd is mapped by tasks, looked up by the identity the host reports for such a mapping.
// This lets a named entry be made for memory that is already a mapping of an entry's object (in this task or
// in a task it was forked from), so the new entry shares that object instead of a snapshot of it.
// A descriptor leaves the tree when its last reference is dropped, under the same lock as lookups.
static dtape_mutex_t dtape_descriptor_identity_lock;

// the fewest shared entries a map has before an insert checks all of them
#define DTAPE_SHARED_ENTRY_SWEEP_MIN 64

static int dtape_map_shared_descriptor_compare(dtape_map_shared_descriptor_t* first, dtape_map_shared_descriptor_t* second) {
	if (first->device != second->device) {
		return first->device < second->device ? -1 : 1;
	}
	if (first->inode != second->inode) {
		return first->inode < second->inode ? -1 : 1;
	}
	return 0;
};

RB_HEAD(dtape_map_shared_descriptor_head, dtape_map_shared_descriptor);
static struct dtape_map_shared_descriptor_head dtape_descriptors_by_identity;
RB_PROTOTYPE_SC(static, dtape_map_shared_descriptor_head, dtape_map_shared_descriptor, identity_link, dtape_map_shared_descriptor_compare);
RB_GENERATE(dtape_map_shared_descriptor_head, dtape_map_shared_descriptor, identity_link, dtape_map_shared_descriptor_compare);

void dtape_memory_init(void) {
	RB_INIT(&dtape_descriptors_by_identity);
	dtape_mutex_init(&dtape_descriptor_identity_lock);
};

static uint64_t dtape_byte_count_to_page_count_round_up(uint64_t byte_count) {
	return (byte_count + (sysconf(_SC_PAGESIZE) - 1)) / sysconf(_SC_PAGESIZE);
};

static uint64_t dtape_byte_count_to_page_count_round_down(uint64_t byte_count) {
	return byte_count / sysconf(_SC_PAGESIZE);
};

static int dtape_map_shared_entry_compare(dtape_map_shared_entry_t* first, dtape_map_shared_entry_t* second) {
	if (first->address < second->address) {
		return -1;
	} else if (first->address > second->address) {
		return 1;
	} else {
		return 0;
	}
};

RB_PROTOTYPE_SC(static, dtape_map_shared_entry_head, dtape_map_shared_entry, link, dtape_map_shared_entry_compare);
RB_GENERATE(dtape_map_shared_entry_head, dtape_map_shared_entry, link, dtape_map_shared_entry_compare);

vm_map_t dtape_vm_map_create(struct dtape_task* task) {
	vm_map_t map = malloc(sizeof(struct _vm_map));
	if (!map) {
		return map;
	}

	os_ref_init(&map->map_refcnt, NULL);

	map->max_offset = MACH_VM_MAX_ADDRESS;
	map->dtape_page_shift = __builtin_ctzl(sysconf(_SC_PAGESIZE));

	map->dtape_task = task;

	RB_INIT(&map->shared_entries);
	dtape_mutex_init(&map->shared_entry_lock);
	map->shared_entry_serial = 0;
	map->shared_entry_count = 0;
	map->shared_entry_sweep_at = DTAPE_SHARED_ENTRY_SWEEP_MIN;

	dtape_mutex_init(&map->copied_lock);
	memset(map->copied_ranges, 0, sizeof(map->copied_ranges));
	map->copied_serial = 0;
	memset(map->range_origins, 0, sizeof(map->range_origins));
	map->next_range_origin = 0;

	return map;
};

static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_create(int memfd, uint64_t size) {
	dtape_map_shared_descriptor_t* desc = malloc(sizeof(dtape_map_shared_descriptor_t));
	if (!desc) {
		return NULL;
	}

	os_ref_init(&desc->refcount, NULL);

	desc->memfd = memfd;
	desc->size = size;
	desc->identified = false;
	desc->sealed = false;

	if (dtape_hooks->fd_identity && dtape_hooks->fd_identity(memfd, &desc->device, &desc->inode)) {
		dtape_mutex_lock(&dtape_descriptor_identity_lock);
		desc->identified = RB_INSERT(dtape_map_shared_descriptor_head, &dtape_descriptors_by_identity, desc) == NULL;
		dtape_mutex_unlock(&dtape_descriptor_identity_lock);
	}

	return desc;
};

// returns a retained descriptor for the memfd with the given identity, or NULL
static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_find(uint64_t device, uint64_t inode) {
	dtape_map_shared_descriptor_t key;
	dtape_map_shared_descriptor_t* found;

	if (inode == 0) {
		return NULL;
	}

	key.device = device;
	key.inode = inode;

	dtape_mutex_lock(&dtape_descriptor_identity_lock);
	found = RB_FIND(dtape_map_shared_descriptor_head, &dtape_descriptors_by_identity, &key);
	if (found) {
		os_ref_retain(&found->refcount);
	}
	dtape_mutex_unlock(&dtape_descriptor_identity_lock);

	return found;
};

static void dtape_map_shared_descriptor_retain(dtape_map_shared_descriptor_t* desc) {
	os_ref_retain(&desc->refcount);
};

static void dtape_map_shared_descriptor_release(dtape_map_shared_descriptor_t* desc) {
	// dropping the last reference and leaving the identity tree are one step for lookups
	dtape_mutex_lock(&dtape_descriptor_identity_lock);
	if (os_ref_release(&desc->refcount) != 0) {
		dtape_mutex_unlock(&dtape_descriptor_identity_lock);
		return;
	}
	if (desc->identified) {
		RB_REMOVE(dtape_map_shared_descriptor_head, &dtape_descriptors_by_identity, desc);
	}
	dtape_mutex_unlock(&dtape_descriptor_identity_lock);

	close(desc->memfd);
	free(desc);
};

static dtape_map_shared_entry_t* dtape_map_shared_entry_create(uint64_t address, uint64_t size, uint64_t page_offset, dtape_map_shared_descriptor_t* descriptor) {
	dtape_map_shared_entry_t* shared_entry = malloc(sizeof(dtape_map_shared_entry_t));
	if (!shared_entry) {
		return NULL;
	}

	shared_entry->address = address;
	shared_entry->size = size;
	shared_entry->page_offset = page_offset;
	shared_entry->descriptor = descriptor;

	dtape_map_shared_descriptor_retain(descriptor);

	return shared_entry;
};

static void dtape_map_shared_entry_destroy(dtape_map_shared_entry_t* shared_entry) {
	dtape_map_shared_descriptor_release(shared_entry->descriptor);
	free(shared_entry);
};

static void dtape_map_insert_shared_entry_locked(dtape_map_t* map, dtape_map_shared_entry_t* shared_entry);

static void dtape_map_unregister_shared_memory(vm_map_t map, uint64_t address, uint64_t size) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	const uint64_t end = address + size;
	dtape_map_shared_entry_t* entry;
	dtape_map_shared_entry_t* next;

	dtape_mutex_lock(&map->shared_entry_lock);
	RB_FOREACH_SAFE(entry, dtape_map_shared_entry_head, &map->shared_entries, next) {
		const uint64_t entry_end = entry->address + entry->size;
		if (entry_end <= address || entry->address >= end)
			continue;

		if (address <= entry->address && end >= entry_end) {
			RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
			--map->shared_entry_count;
			dtape_map_shared_entry_destroy(entry);
			continue;
		}

		if (address <= entry->address) {
			const uint64_t removed = end - entry->address;
			RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
			entry->address = end;
			entry->size -= removed;
			entry->page_offset += removed / page_size;
			RB_INSERT(dtape_map_shared_entry_head, &map->shared_entries, entry);
			continue;
		}

		if (end >= entry_end) {
			entry->size = address - entry->address;
			continue;
		}

		// The removed range is in the middle. If the second tree node cannot be
		// allocated, discard the registration rather than leave a stale range.
		dtape_map_shared_entry_t* right = dtape_map_shared_entry_create(end,
			entry_end - end,
			entry->page_offset + (end - entry->address) / page_size,
			entry->descriptor);
		if (!right) {
			RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
			--map->shared_entry_count;
			dtape_map_shared_entry_destroy(entry);
			continue;
		}
		entry->size = address - entry->address;
		dtape_map_insert_shared_entry_locked(map, right);
	}
	dtape_mutex_unlock(&map->shared_entry_lock);
}

// Whether every byte in the entry is still mapped from the expected object
// offset. This guards against replacement paths that did not send an explicit
// unregister notification.
static bool dtape_map_shared_object_mapped(dtape_map_t* map, uint64_t address, uint64_t size,
		uint64_t page_offset, dtape_map_shared_descriptor_t* descriptor) {
	const uint64_t end = address + size;
	dtape_memory_region_info_t region_info;
	uint64_t expected_offset = page_offset * sysconf(_SC_PAGESIZE);

	if (!descriptor->identified) {
		return true;
	}

	while (address < end) {
		uint64_t region_end;

		if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, address, &region_info))
			return false;

		region_end = region_info.start_address + region_info.page_count * sysconf(_SC_PAGESIZE);
		if (region_info.start_address > address || region_end <= address ||
				!region_info.shared || region_info.device != descriptor->device ||
				region_info.inode != descriptor->inode ||
				region_info.map_offset + (address - region_info.start_address) != expected_offset)
			return false;

		uint64_t next = region_end < end ? region_end : end;
		expected_offset += next - address;
		address = next;
	}

	return true;
};

/**
 * Drops the shared entries that overlap the given range and whose object the task no longer maps anywhere in the entry's range.
 *
 * The server is not told when a task unmaps a shared entry (or maps something else over it), so such an entry would
 * otherwise keep its object (and the memfd behind it) until the task dies, and a later remap or memory entry of new memory
 * at the same address would share the old object instead of the task's memory.
 */
static void dtape_map_sweep_shared_entries(dtape_map_t* map, uint64_t address, uint64_t size) {
	typedef struct {
		uint64_t address;
		uint64_t size;
		uint64_t serial;
		uint64_t page_offset;
		dtape_map_shared_descriptor_t* descriptor;
		bool mapped;
	} candidate_t;
	const uint64_t end = (size > UINT64_MAX - address) ? UINT64_MAX : address + size;
	dtape_map_shared_entry_t* entry;
	candidate_t* candidates;
	size_t count = 0;

	// the task's memory is looked up without holding the lock (a lookup may block), so note the entries first...
	dtape_mutex_lock(&map->shared_entry_lock);
	if (map->shared_entry_count == 0) {
		dtape_mutex_unlock(&map->shared_entry_lock);
		return;
	}
	candidates = malloc(map->shared_entry_count * sizeof(*candidates));
	if (!candidates) {
		dtape_mutex_unlock(&map->shared_entry_lock);
		return;
	}
	RB_FOREACH(entry, dtape_map_shared_entry_head, &map->shared_entries) {
		if (count == map->shared_entry_count) {
			break;
		}
		if (entry->address + entry->size <= address || entry->address >= end) {
			continue;
		}
		candidates[count++] = (candidate_t) { entry->address, entry->size, entry->serial,
			entry->page_offset, entry->descriptor, true };
		dtape_map_shared_descriptor_retain(entry->descriptor);
	}
	dtape_mutex_unlock(&map->shared_entry_lock);

	for (size_t i = 0; i < count; ++i) {
		candidates[i].mapped = dtape_map_shared_object_mapped(map, candidates[i].address,
			candidates[i].size, candidates[i].page_offset, candidates[i].descriptor);
	}

	// ...and drop the unmapped ones that are still there
	dtape_mutex_lock(&map->shared_entry_lock);
	for (size_t i = 0; i < count; ++i) {
		dtape_map_shared_entry_t key;

		if (candidates[i].mapped) {
			continue;
		}
		key.address = candidates[i].address;
		entry = RB_FIND(dtape_map_shared_entry_head, &map->shared_entries, &key);
		if (entry && entry->serial == candidates[i].serial) {
			RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
			--map->shared_entry_count;
			dtape_map_shared_entry_destroy(entry);
		}
	}
	dtape_mutex_unlock(&map->shared_entry_lock);

	for (size_t i = 0; i < count; ++i) {
		dtape_map_shared_descriptor_release(candidates[i].descriptor);
	}
	free(candidates);
};

static void dtape_map_insert_shared_entry_locked(dtape_map_t* map, dtape_map_shared_entry_t* shared_entry) {
	dtape_map_shared_entry_t* replaced;

	shared_entry->serial = map->shared_entry_serial++;
	replaced = RB_INSERT(dtape_map_shared_entry_head, &map->shared_entries, shared_entry);
	if (replaced) {
		// the task mapped the new entry's object over the one that was mapped at this address
		RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, replaced);
		dtape_map_shared_entry_destroy(replaced);
		RB_INSERT(dtape_map_shared_entry_head, &map->shared_entries, shared_entry);
	} else {
		++map->shared_entry_count;
	}
};

static void dtape_map_insert_shared_entry(dtape_map_t* map, dtape_map_shared_entry_t* shared_entry) {
	bool sweep;

	dtape_mutex_lock(&map->shared_entry_lock);
	dtape_map_insert_shared_entry_locked(map, shared_entry);
	sweep = map->shared_entry_count >= map->shared_entry_sweep_at;
	dtape_mutex_unlock(&map->shared_entry_lock);

	if (sweep) {
		// Each time the count doubles, every entry is checked, so the entries the task no longer maps are dropped
		// with an amount of work proportional to the number of inserts.
		dtape_map_sweep_shared_entries(map, 0, UINT64_MAX);

		dtape_mutex_lock(&map->shared_entry_lock);
		map->shared_entry_sweep_at = map->shared_entry_count * 2;
		if (map->shared_entry_sweep_at < DTAPE_SHARED_ENTRY_SWEEP_MIN) {
			map->shared_entry_sweep_at = DTAPE_SHARED_ENTRY_SWEEP_MIN;
		}
		dtape_mutex_unlock(&map->shared_entry_lock);
	}
};

bool dtape_vm_map_inherit_shared_entries(vm_map_t map, vm_map_t parent_map) {
	dtape_map_shared_entry_t* parent_entry;
	bool success = true;

	if (!parent_map) {
		return true;
	}
	// Do not copy registrations invalidated by an unreported host replacement.
	dtape_map_sweep_shared_entries(parent_map, 0, UINT64_MAX);

	dtape_mutex_lock(&parent_map->shared_entry_lock);
	RB_FOREACH(parent_entry, dtape_map_shared_entry_head, &parent_map->shared_entries) {
		dtape_map_shared_entry_t* entry = dtape_map_shared_entry_create(parent_entry->address,
			parent_entry->size, parent_entry->page_offset, parent_entry->descriptor);
		if (!entry) {
			success = false;
			break;
		}
		dtape_map_insert_shared_entry_locked(map, entry);
	}
	dtape_mutex_unlock(&parent_map->shared_entry_lock);

	return success;
};

int dtape_task_register_shared_memory(dtape_task_t* task, int fd, uint64_t address, uint64_t size) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	dtape_map_shared_descriptor_t* descriptor;
	dtape_map_shared_entry_t* entry;

	if (fd < 0) {
		return EBADF;
	}
	if (size == 0 || (address & (page_size - 1)) != 0 ||
		(size & (page_size - 1)) != 0 || address + size < address) {
		close(fd);
		return EINVAL;
	}

	descriptor = dtape_map_shared_descriptor_create(fd, size);
	if (!descriptor) {
		close(fd);
		return ENOMEM;
	}
	entry = dtape_map_shared_entry_create(address, size, 0, descriptor);
	if (!entry) {
		dtape_map_shared_descriptor_release(descriptor);
		return ENOMEM;
	}

	dtape_map_insert_shared_entry(task->xnu_task.map, entry);
	dtape_map_shared_descriptor_release(descriptor);
	return 0;
};

int dtape_task_unregister_shared_memory(dtape_task_t* task, uint64_t address, uint64_t size) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);

	if (size == 0 || (address & (page_size - 1)) != 0 ||
			(size & (page_size - 1)) != 0 || address + size < address)
		return EINVAL;

	dtape_map_unregister_shared_memory(task->xnu_task.map, address, size);
	return 0;
}

/**
 * Returns entries in-order.
 * If the number of entries returned is equal to the space provided and the address of the last entry returned still falls
 * within the target region, there may be additional entries intersecting the region. You can call this function again with
 * the address just after the last entry to continue searching.
 */
static size_t dtape_map_find_shared_entries_locked(dtape_map_t* map, uint64_t address, uint64_t size, dtape_map_shared_entry_t** out_entries, size_t entry_count) {
	dtape_map_shared_entry_t* entry;
	size_t count = 0;

	if (entry_count == 0) {
		return count;
	}

	RB_FOREACH(entry, dtape_map_shared_entry_head, &map->shared_entries) {
		// entries and the region are half-open ranges: an entry that ends where the region starts,
		// or starts where it ends, is only adjacent to it
		if (entry->address + entry->size <= address || entry->address >= address + size) {
			continue;
		}

		out_entries[count++] = entry;

		if (count == entry_count) {
			break;
		}
	}

	return count;
};

void dtape_vm_map_destroy(vm_map_t map) {
	if (os_ref_release(&map->map_refcnt) != 0) {
		panic("VM map still in-use at destruction");
	}

	dtape_map_shared_entry_t* entry;
	dtape_map_shared_entry_t* tmp;

	dtape_mutex_lock(&map->shared_entry_lock);
	RB_FOREACH_SAFE(entry, dtape_map_shared_entry_head, &map->shared_entries, tmp) {
		RB_REMOVE(dtape_map_shared_entry_head, &map->shared_entries, entry);
		dtape_map_shared_entry_destroy(entry);
	}
	map->shared_entry_count = 0;
	dtape_mutex_unlock(&map->shared_entry_lock);

	for (size_t i = 0; i < DTAPE_COPIED_RANGE_COUNT; ++i) {
		if (map->copied_ranges[i].snapshot) {
			dtape_map_shared_descriptor_release(map->copied_ranges[i].snapshot);
		}
	}

	free(map);
};

// A map is part of its task here: it is destroyed with the task (dtape_vm_map_destroy()), and what is done to it goes
// through the task's process. A reference to the map other than the task's own therefore also holds the task, so that
// the task, and the map with it, are destroyed only once every such reference is gone. (On XNU a map outlives its task.)
// Without this, a call holding a map converted from a task port (mach_vm_region from ps, for example) while the task's
// process died found its map destroyed under it.

void vm_map_reference(vm_map_t map) {
	if (map == VM_MAP_NULL) {
		return;
	}
	os_ref_retain(&map->map_refcnt);
	if (map->dtape_task) {
		task_reference(&map->dtape_task->xnu_task);
	}
};

void vm_map_deallocate(vm_map_t map) {
	// the generated Mach server stubs release every converted map, and a port that is not a task port converts to a null one
	if (map == VM_MAP_NULL) {
		return;
	}
	dtape_task_t* task = map->dtape_task;
	os_ref_release_live(&map->map_refcnt);
	if (task) {
		// the last reference to the task destroys it, and the map with it
		task_deallocate(&task->xnu_task);
	}
};

// TODO: zone-based allocations could be optimized to not just use malloc

zone_t zone_create(const char* name, vm_size_t size, zone_create_flags_t flags) {
	zone_t zone = malloc(sizeof(struct zone));
	if (!zone) {
		return ZONE_NULL;
	}
	zone->name = name;
	zone->size = size;
	return zone;
};

void zdestroy(zone_t zone) {
	free(zone);
};

void* zalloc(zone_or_view_t zone_or_view) {
	return malloc(zone_or_view.zov_zone->size);
};

void* zalloc_flags(zone_or_view_t zone_or_view, zalloc_flags_t flags) {
	void* ptr = zalloc(zone_or_view);
	if (!ptr) {
		return ptr;
	}

	if (flags & Z_ZERO) {
		memset(ptr, 0, zone_or_view.zov_zone->size);
	}

	return ptr;
};

void (zfree)(zone_or_view_t zone_or_view, void* elem) {
	free(elem);
};

void zone_id_require(zone_id_t zone_id, vm_size_t elem_size, void* addr) {
	dtape_stub_safe();
};

void zone_require(zone_t zone, void* addr) {
	dtape_stub_safe();
};

zone_t zinit(vm_size_t size, vm_size_t max, vm_size_t alloc, const char* name) {
	return zone_create(name, size, 0);
};

void (kheap_free)(kalloc_heap_t kheap, void* addr, vm_size_t size) {
	free(addr);
};

void (kheap_free_addr)(kalloc_heap_t kheap, void* addr) {
	kheap_free(kheap, addr, 0);
};

void (kfree)(void* addr, vm_size_t size) {
	free(addr);
};

struct kalloc_result kalloc_ext(kalloc_heap_t kheap, vm_size_t req_size, zalloc_flags_t flags, vm_allocation_site_t* site) {
	if (flags & Z_ZERO) {
		return (struct kalloc_result) { .addr = calloc(1, req_size), .size = req_size };
	} else {
		return (struct kalloc_result) { .addr = malloc(req_size), .size = req_size };
	}
};

const char* zone_heap_name(zone_t zone) {
	dtape_stub_safe();
	return "";
};

const char* zone_name(zone_t zone) {
	return zone->name;
};

void* zalloc_permanent(vm_size_t size, vm_offset_t align_mask) {
	size_t power_of_2 = (sizeof(long long) * 8) - __builtin_clzll(align_mask);
	void* memory = aligned_alloc(1 << power_of_2, size);
	if (!memory) {
		return memory;
	}

	memset(memory, 0, sizeof(size));
	return memory;
};

void vm_page_free_reserve(int pages) {
	dtape_stub_safe();
};

kern_return_t kernel_memory_allocate(vm_map_t map, vm_offset_t* addrp, vm_size_t size, vm_offset_t mask, kma_flags_t flags, vm_tag_t tag) {
	void* ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
	if (ptr == MAP_FAILED) {
		return KERN_FAILURE;
	}

	*addrp = (vm_offset_t)ptr;
	return KERN_SUCCESS;
};

kern_return_t vm_deallocate(vm_map_t map, vm_offset_t start, vm_size_t size) {
	return munmap((void*)start, size) == 0;
};

kern_return_t vm_allocate_kernel(vm_map_t map, vm_offset_t* addr, vm_size_t size, int flags, vm_tag_t tag) {
	mach_vm_offset_t tmp;
	kern_return_t status = mach_vm_allocate_kernel(map, &tmp, size, flags, tag);
	if (status == KERN_SUCCESS) {
		*addr = tmp;
	}
	return status;
};

kern_return_t kmem_alloc(vm_map_t map, vm_offset_t* addrp, vm_size_t size, vm_tag_t tag) {
	return kernel_memory_allocate(map, addrp, size, 0, 0, tag);
};

void kmem_free(vm_map_t map, vm_offset_t addr, vm_size_t size) {
	vm_deallocate(map, addr, size);
};

kern_return_t copyoutmap(vm_map_t map, void* fromdata, vm_map_address_t toaddr, vm_size_t length) {
	if (map == kernel_map) {
		memmove((void*)toaddr, fromdata, length);
		return KERN_SUCCESS;
	} else {
		return dtape_hooks->task_write_memory(map->dtape_task->context, toaddr, fromdata, length) ? KERN_SUCCESS : KERN_FAILURE;
	}
};

kern_return_t copyinmap(vm_map_t map, vm_map_offset_t fromaddr, void* todata, vm_size_t length) {
	if (map == kernel_map) {
		memmove(todata, (const void*)fromaddr, length);
		return KERN_SUCCESS;
	} else {
		return dtape_hooks->task_read_memory(map->dtape_task->context, fromaddr, todata, length) ? KERN_SUCCESS : KERN_FAILURE;
	}
};

int (copyin)(const user_addr_t user_addr, void* kernel_addr, vm_size_t nbytes) {
	return (copyinmap(current_map(), user_addr, kernel_addr, nbytes) == KERN_SUCCESS) ? 0 : EFAULT;
};

/* explicit destination map (see memory.h). */
int dtape_copyout_on_map(vm_map_t map, const void* kernel_addr, user_addr_t user_addr, vm_size_t nbytes) {
	// it doesn't actually modify kernel_addr
	return (copyoutmap(map, (void*)kernel_addr, user_addr, nbytes) == KERN_SUCCESS) ? 0 : EFAULT;
};

int (copyout)(const void* kernel_addr, user_addr_t user_addr, vm_size_t nbytes) {
	return dtape_copyout_on_map(current_map(), kernel_addr, user_addr, nbytes);
};

#ifndef copyinmsg
int copyinmsg(const user_addr_t user_addr, char* kernel_addr, mach_msg_size_t nbytes) {
	return (copyin)(user_addr, kernel_addr, nbytes);
};
#endif

int dtape_copyoutmsg_on_map(vm_map_t map, const char* kernel_addr, user_addr_t user_addr, mach_msg_size_t nbytes) {
	return dtape_copyout_on_map(map, kernel_addr, user_addr, nbytes);
};

#ifndef copyoutmsg
int copyoutmsg(const char* kernel_addr, user_addr_t user_addr, mach_msg_size_t nbytes) {
	return dtape_copyoutmsg_on_map(current_map(), kernel_addr, user_addr, nbytes);
};
#endif

kern_return_t kmem_suballoc(vm_map_t parent, vm_offset_t* addr, vm_size_t size, boolean_t pageable, int flags, vm_map_kernel_flags_t vmk_flags, vm_tag_t tag, vm_map_t* new_map) {
	// this is enough to satisfy ipc_init
	dtape_stub();
	*new_map = parent;
	return KERN_SUCCESS;
};

boolean_t vm_kernel_map_is_kernel(vm_map_t map) {
	return map == kernel_map || map == ipc_kernel_map;
};

void vm_map_copy_discard(vm_map_copy_t copy) {
	if (copy == VM_MAP_COPY_NULL) {
		return;
	}
	free(copy);
};

kern_return_t vm_map_copyin_common(vm_map_t src_map, vm_map_address_t src_addr, vm_map_size_t len, boolean_t src_destroy, boolean_t src_volatile, vm_map_copy_t* copy_result, boolean_t use_maxprot) {
	// XNU only performs a kernel buffer copy when the data is sufficiently small;
	// however, we always perform a kernel buffer copy just to make it easier for ourselves

	// this code has been adapted from vm_map_copyin_kernel_buffer() in osfmk/vm/vm_map.c

	kern_return_t kr;

	// a size that wraps the allocation below (sizeof + len), or a range that wraps the address space: the size comes from
	// the caller (mach_vm_read_overwrite and mach_vm_read_list take 64-bit ones), and the copy into a wrapped allocation
	// would overrun it
	if (len > SIZE_MAX - sizeof(struct vm_map_copy) || src_addr + len < src_addr) {
		return KERN_INVALID_ARGUMENT;
	}

	vm_map_copy_t copy = malloc(sizeof(struct vm_map_copy) + len);
	if (copy == NULL) {
		return KERN_RESOURCE_SHORTAGE;
	}

	copy->type = VM_MAP_COPY_KERNEL_BUFFER;
	copy->size = len;
	copy->offset = 0;
	copy->cpy_kdata = copy->dtape_copy_data;

	kr = copyinmap(src_map, src_addr, copy->cpy_kdata, (vm_size_t)len);
	if (kr != KERN_SUCCESS) {
		free(copy);
		// as vm_map_copyin_kernel_buffer() does: a source that cannot be read is an invalid address. macOS 26.7.3 and
		// 10.14.4 answer KERN_INVALID_ADDRESS from mach_vm_read_overwrite() for page zero and for an address
		// with bit 60 set (a Swift async frame pointer). Crash reporters walking a stack end the walk on it;
		// any other error makes them give up the whole report.
		return KERN_INVALID_ADDRESS;
	}

	if (src_destroy) {
		vm_map_remove(src_map, vm_map_trunc_page(src_addr, VM_MAP_PAGE_MASK(src_map)), vm_map_round_page(src_addr + len, VM_MAP_PAGE_MASK(src_map)), 0);
	}

	*copy_result = copy;
	return KERN_SUCCESS;
};

static kern_return_t vm_map_copyout_kernel_buffer(vm_map_t map, vm_map_address_t* addr, vm_map_copy_t copy, vm_map_size_t copy_size, boolean_t overwrite, boolean_t consume_on_success) {
	kern_return_t kr = KERN_SUCCESS;

	if (!overwrite) {
		// we need to allocate memory for this copy

		if (map == kernel_map) {
			*addr = (uintptr_t)mmap(NULL, copy_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (*addr == (uintptr_t)MAP_FAILED) {
				return KERN_RESOURCE_SHORTAGE;
			}
		} else {
			// a message being received may have had its region mapped already (see dtape_kmsg_reserve_out_of_line())
			*addr = dtape_thread_take_reserved_region(copy);
			if (*addr == 0) {
				*addr = dtape_hooks->task_allocate_pages(map->dtape_task->context, dtape_byte_count_to_page_count_round_up(copy_size), PROT_READ | PROT_WRITE, 0, 0);
			}
			if (*addr == 0) {
				return KERN_RESOURCE_SHORTAGE;
			}
		}
	}

	if (copyoutmap(map, copy->cpy_kdata, *addr, (vm_size_t)copy_size)) {
		kr = KERN_INVALID_ADDRESS;
	}

	if (kr != KERN_SUCCESS) {
		if (!overwrite) {
			// clean up the space we allocate earlier
			vm_map_remove(map, vm_map_trunc_page(*addr, VM_MAP_PAGE_MASK(map)), vm_map_round_page((*addr + vm_map_round_page(copy_size, VM_MAP_PAGE_MASK(map))), VM_MAP_PAGE_MASK(map)), 0);
			*addr = 0;
		}
	} else {
		// copy was successful
		if (consume_on_success) {
			free(copy);
		}
	}

	return kr;
};

kern_return_t vm_map_copy_overwrite(vm_map_t dst_map, vm_map_offset_t dst_addr, vm_map_copy_t copy, vm_map_size_t copy_size, boolean_t interruptible) {
	if (copy == VM_MAP_COPY_NULL) {
		return KERN_SUCCESS;
	}

	return vm_map_copyout_kernel_buffer(dst_map, &dst_addr, copy, copy->size, TRUE, TRUE);
};

kern_return_t vm_map_copyout_size(vm_map_t dst_map, vm_map_address_t* dst_addr, vm_map_copy_t copy, vm_map_size_t copy_size) {
	if (copy == VM_MAP_COPY_NULL) {
		*dst_addr = 0;
		return KERN_SUCCESS;
	}

	if (copy->size != copy_size) {
		*dst_addr = 0;
		return KERN_FAILURE;
	}

	return vm_map_copyout_kernel_buffer(dst_map, dst_addr, copy, copy_size, FALSE, TRUE);
};

kern_return_t vm_map_copyout(vm_map_t dst_map, vm_map_address_t* dst_addr, vm_map_copy_t copy) {
	return vm_map_copyout_size(dst_map, dst_addr, copy, copy ? copy->size : 0);
};

boolean_t vm_map_copy_validate_size(vm_map_t dst_map, vm_map_copy_t copy, vm_map_size_t* size) {
	if (copy == VM_MAP_COPY_NULL) {
		return FALSE;
	}
	return *size == copy->size;
};

kern_return_t vm_map_remove(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end, boolean_t flags) {
	if (map == kernel_map) {
		if (munmap((void*)start, end - start) < 0) {
			return KERN_FAILURE;
		}
		return KERN_SUCCESS;
	} else {
		if (dtape_hooks->task_free_pages(map->dtape_task->context, start, dtape_byte_count_to_page_count_round_down(end - start)) < 0) {
			return KERN_FAILURE;
		}
		dtape_map_unregister_shared_memory(map, start, end - start);
		return KERN_SUCCESS;
	}
};

kern_return_t mach_vm_allocate_kernel(vm_map_t map, mach_vm_offset_t* addr, mach_vm_size_t size, int flags, vm_tag_t tag) {
	if (map == kernel_map) {
		vm_offset_t tmp;
		kern_return_t kr = kernel_memory_allocate(map, &tmp, size, VM_MAP_PAGE_MASK(map), flags, tag);
		if (kr == KERN_SUCCESS) {
			*addr = tmp;
		}
		return kr;
	} else {
		// mach_vm_allocate_kernel allocates with default protection
		uintptr_t tmp = dtape_hooks->task_allocate_pages(map->dtape_task->context, dtape_byte_count_to_page_count_round_up(size), PROT_READ | PROT_WRITE, 0, 0);
		if (tmp == 0) {
			return KERN_RESOURCE_SHORTAGE;
		}
		*addr = tmp;
		return KERN_SUCCESS;
	}
};

static bool is_named_entry_port(ipc_port_t port) {
	return IP_VALID(port) && ip_kotype(port) == IKOT_NAMED_ENTRY;
};

kern_return_t mach_memory_entry_allocate(vm_named_entry_t* user_entry_p, ipc_port_t* user_handle_p) {
	vm_named_entry_t user_entry = kalloc(sizeof(*user_entry));
	if (user_entry == NULL) {
		return KERN_FAILURE;
	}
	bzero(user_entry, sizeof(*user_entry));

	named_entry_lock_init(user_entry);
	user_entry->backing.copy = NULL;
	user_entry->protection = VM_PROT_NONE;
	user_entry->ref_count = 1;
	user_entry->dtape_descriptor = NULL;
	user_entry->dtape_pieces = NULL;

	ipc_port_t user_handle = ipc_kobject_alloc_port((ipc_kobject_t)user_entry, IKOT_NAMED_ENTRY, IPC_KOBJECT_ALLOC_MAKE_SEND | IPC_KOBJECT_ALLOC_NSREQUEST);
	if (user_handle == IP_NULL) {
		named_entry_lock_destroy(user_entry);
		kfree(user_entry, sizeof(*user_entry));
		return KERN_FAILURE;
	}

	*user_entry_p = user_entry;
	*user_handle_p = user_handle;
	return KERN_SUCCESS;
};

// One part of the memory of an entry for a range that several objects back: `size` bytes of an object from `page_offset`.
typedef struct dtape_memory_entry_piece {
	dtape_map_shared_descriptor_t* descriptor;
	uint64_t page_offset;
	uint64_t size;
} dtape_memory_entry_piece_t;

// The parts of such an entry, in the order of the range. They don't change once the entry has them.
typedef struct dtape_memory_entry_pieces {
	size_t count;
	dtape_memory_entry_piece_t pieces[];
} dtape_memory_entry_pieces_t;

// Lets go of the objects of the pieces and frees them; Example (#bybylang): fn destroy(pieces) { for p in pieces { release(p.object) }; free(pieces) }
static void dtape_memory_entry_pieces_destroy(dtape_memory_entry_pieces_t* pieces) {
	for (size_t i = 0; i < pieces->count; ++i) {
		dtape_map_shared_descriptor_release(pieces->pieces[i].descriptor);
	}
	free(pieces);
};

// Whether the port stands for an entry made of several pieces; Example (#bybylang): fn has_pieces(port) { port is Entry && port.entry.pieces != nil }
static bool dtape_memory_entry_has_pieces(ipc_port_t port) {
	return is_named_entry_port(port) && ((vm_named_entry_t)ip_get_kobject(port))->dtape_pieces != NULL;
};

// the entry the port stands for, or NULL if it has no memory (or has it in pieces)
static vm_named_entry_t dtape_memory_entry_from_port(ipc_port_t port) {
	if (!is_named_entry_port(port)) {
		return NULL;
	}
	vm_named_entry_t entry = (vm_named_entry_t)ip_get_kobject(port);
	// (dtape_memory_entry_make_writable() may be replacing the descriptor)
	named_entry_lock(entry);
	bool has_memory = entry->dtape_descriptor != NULL;
	named_entry_unlock(entry);
	return has_memory ? entry : NULL;
};

// creates a zero-filled memfd of `size` bytes and, if asked, maps it in the server so it can be filled
static dtape_map_shared_descriptor_t* dtape_memory_entry_descriptor_create(uint64_t size, void** out_server_mapping) {
	int memfd = memfd_create("darling-memory-entry", MFD_CLOEXEC);
	if (memfd < 0) {
		return NULL;
	}

	if (ftruncate(memfd, size) < 0) {
		close(memfd);
		return NULL;
	}

	if (out_server_mapping) {
		*out_server_mapping = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, memfd, 0);
		if (*out_server_mapping == MAP_FAILED) {
			close(memfd);
			return NULL;
		}
	}

	dtape_map_shared_descriptor_t* descriptor = dtape_map_shared_descriptor_create(memfd, size);
	if (!descriptor) {
		if (out_server_mapping) {
			munmap(*out_server_mapping, size);
		}
		close(memfd);
	}
	return descriptor;
};

// Below this size, copying costs about as much as comparing.
#define DTAPE_COPY_SNAPSHOT_MIN (1024 * 1024)
// A task's snapshots stay until the task copies other contents or dies, so there is a limit to what they can take.
#define DTAPE_COPY_SNAPSHOT_MAX (16 * 1024 * 1024)
#define DTAPE_COPY_SNAPSHOT_MAX_WAIT 64
#define DTAPE_COPY_SNAPSHOT_CHUNK (256 * 1024)

// whether the task's memory has the same contents as the snapshot from `offset` on
static bool dtape_snapshot_is_current(vm_map_t map, uint64_t address, uint64_t size, dtape_map_shared_descriptor_t* snapshot, uint64_t offset) {
	bool same = false;
	// (Linux before 6.7 refuses a shared mapping of a file that is sealed against writing, unless the descriptor is read-only.)
	void* contents = mmap(NULL, size, PROT_READ, MAP_PRIVATE, snapshot->memfd, offset);
	void* chunk = malloc(DTAPE_COPY_SNAPSHOT_CHUNK);

	if (contents != MAP_FAILED && chunk) {
		same = true;
		for (uint64_t done = 0; same && done < size; done += DTAPE_COPY_SNAPSHOT_CHUNK) {
			uint64_t length = size - done;
			if (length > DTAPE_COPY_SNAPSHOT_CHUNK) {
				length = DTAPE_COPY_SNAPSHOT_CHUNK;
			}
			same = copyinmap(map, address + done, chunk, length) == KERN_SUCCESS && memcmp(chunk, (const char*)contents + done, length) == 0;
		}
	}
	if (contents != MAP_FAILED) {
		munmap(contents, size);
	}
	free(chunk);
	return same;
};

// a descriptor of the current contents of the task's memory, which nobody can change
static dtape_map_shared_descriptor_t* dtape_snapshot_create(vm_map_t map, uint64_t address, uint64_t size) {
	dtape_map_shared_descriptor_t* snapshot = NULL;
	int memfd = memfd_create("darling-memory-copy", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	if (memfd < 0) {
		return NULL;
	}

	bool success = false;
	void* chunk = malloc(DTAPE_COPY_SNAPSHOT_CHUNK);
	if (chunk) {
		success = true;
		for (uint64_t done = 0; success && done < size;) {
			uint64_t length = size - done;
			if (length > DTAPE_COPY_SNAPSHOT_CHUNK) {
				length = DTAPE_COPY_SNAPSHOT_CHUNK;
			}
			success = copyinmap(map, address + done, chunk, length) == KERN_SUCCESS && pwrite(memfd, chunk, length, done) == (ssize_t)length;
			done += length;
		}
		free(chunk);
	}

	if (success && fcntl(memfd, LINUX_F_ADD_SEALS, LINUX_F_SEAL_ALL) == 0) {
		snapshot = dtape_map_shared_descriptor_create(memfd, size);
	}
	if (!snapshot) {
		close(memfd);
		return NULL;
	}
	snapshot->sealed = true;
	return snapshot;
};

static dtape_copied_range_t* dtape_find_copied_range_locked(vm_map_t map, uint64_t address, uint64_t size) {
	for (size_t i = 0; i < DTAPE_COPIED_RANGE_COUNT; ++i) {
		if (map->copied_ranges[i].address == address && map->copied_ranges[i].size == size) {
			return &map->copied_ranges[i];
		}
	}
	return NULL;
};

// where the contents of the range were copied from, or the range's own address if that is not known
static uint64_t dtape_range_origin_locked(vm_map_t map, uint64_t address, uint64_t size) {
	for (size_t i = 0; i < DTAPE_RANGE_ORIGIN_COUNT; ++i) {
		const dtape_range_origin_t* origin = &map->range_origins[i];
		if (address >= origin->address && size <= origin->size && address - origin->address <= origin->size - size) {
			return origin->source + (address - origin->address);
		}
	}
	return address;
};

static void dtape_forget_range_origin_locked(vm_map_t map, uint64_t address, uint64_t size) {
	for (size_t i = 0; i < DTAPE_RANGE_ORIGIN_COUNT; ++i) {
		dtape_range_origin_t* origin = &map->range_origins[i];
		if (address < origin->address + origin->size && origin->address < address + size) {
			*origin = (dtape_range_origin_t) { 0 };
		}
	}
};

/*
 * Remembers a copy within the task (mach_vm_copy()). A task may serve a large range by copying it to a new address each
 * time and making an entry for the copy: the entries are then counted for the range the copies came from.
 *
 * This is only a hint. The server doesn't see it when either side is written, unmapped or replaced, so the contents of
 * the range an entry is made for are what is compared, always.
 */
static void dtape_note_range_origin(vm_map_t map, uint64_t source, uint64_t size, uint64_t address) {
	if (size < DTAPE_COPY_SNAPSHOT_MIN || size > DTAPE_COPY_SNAPSHOT_MAX) {
		return;
	}
	dtape_mutex_lock(&map->copied_lock);
	// a copy of a copy comes from where the first one did
	source = dtape_range_origin_locked(map, source, size);
	dtape_forget_range_origin_locked(map, address, size);
	if (source != address) {
		map->range_origins[map->next_range_origin] = (dtape_range_origin_t) { .address = address, .source = source, .size = size };
		map->next_range_origin = (map->next_range_origin + 1) % DTAPE_RANGE_ORIGIN_COUNT;
	}
	dtape_mutex_unlock(&map->copied_lock);
};

/*
 * The memory for an entry that holds a copy of the task's range (MAP_MEM_VM_COPY). A task that serves the same large range to many others makes such an entry for each of them. On
 * macOS all of these share the pages of the range, copy-on-write. Here the entries share one snapshot, as long as the
 * range still has the same contents, which are compared each time.
 *
 * Returns the snapshot (retained), or NULL if the range is to be copied into memory of the entry's own. The first
 * entry for a range makes no snapshot, as most ranges are only copied once. When the contents have changed, the
 * snapshot is dropped, and twice as many copies as the last time go by before the next one is made: memory that changes
 * all the time is copied as if there were no snapshots. The task's last few ranges are remembered, a range that was
 * copied from another one within the task as that one (see dtape_note_range_origin()).
 */
static dtape_map_shared_descriptor_t* dtape_copied_range_snapshot(vm_map_t map, uint64_t address, uint64_t size) {
	dtape_map_shared_descriptor_t* snapshot;
	dtape_copied_range_t* range;
	uint64_t origin;

	dtape_mutex_lock(&map->copied_lock);
	origin = dtape_range_origin_locked(map, address, size);
	range = dtape_find_copied_range_locked(map, origin, size);
	if (!range) {
		// the task may have moved what it serves: another range of this size may have the same contents
		for (size_t i = 0; i < DTAPE_COPIED_RANGE_COUNT; ++i) {
			snapshot = map->copied_ranges[i].size == size ? map->copied_ranges[i].snapshot : NULL;
			if (!snapshot) {
				continue;
			}
			dtape_map_shared_descriptor_retain(snapshot);
			dtape_mutex_unlock(&map->copied_lock);
			if (dtape_snapshot_is_current(map, address, size, snapshot, 0)) {
				return snapshot;
			}
			dtape_map_shared_descriptor_release(snapshot);
			dtape_mutex_lock(&map->copied_lock);
		}

		range = &map->copied_ranges[0];
		for (size_t i = 1; i < DTAPE_COPIED_RANGE_COUNT; ++i) {
			if (map->copied_ranges[i].serial < range->serial) {
				range = &map->copied_ranges[i];
			}
		}
		snapshot = range->snapshot;
		*range = (dtape_copied_range_t) { .address = origin, .size = size, .copies_after_change = 1, .serial = ++map->copied_serial };
		dtape_mutex_unlock(&map->copied_lock);
		if (snapshot) {
			dtape_map_shared_descriptor_release(snapshot);
		}
		return NULL;
	}
	range->serial = ++map->copied_serial;
	snapshot = range->snapshot;
	if (snapshot) {
		dtape_map_shared_descriptor_retain(snapshot);
	} else if (range->copies_until_snapshot > 0) {
		--range->copies_until_snapshot;
		dtape_mutex_unlock(&map->copied_lock);
		return NULL;
	}
	dtape_mutex_unlock(&map->copied_lock);

	// the task's memory is read without the lock, as that may block; the range may be forgotten meanwhile
	if (snapshot) {
		if (dtape_snapshot_is_current(map, address, size, snapshot, 0)) {
			return snapshot;
		}

		if (origin != address && dtape_snapshot_is_current(map, origin, size, snapshot, 0)) {
			// it is the copy that has changed, or other memory is there now: a range of its own from here on
			dtape_map_shared_descriptor_release(snapshot);
			dtape_mutex_lock(&map->copied_lock);
			dtape_forget_range_origin_locked(map, address, size);
			dtape_mutex_unlock(&map->copied_lock);
			return NULL;
		}

		dtape_mutex_lock(&map->copied_lock);
		range = dtape_find_copied_range_locked(map, origin, size);
		bool dropped = range && range->snapshot == snapshot;
		if (dropped) {
			range->snapshot = NULL;
			if (range->copies_after_change < DTAPE_COPY_SNAPSHOT_MAX_WAIT) {
				range->copies_after_change *= 2;
			}
			// this copy is one of them
			range->copies_until_snapshot = range->copies_after_change - 1;
		}
		dtape_mutex_unlock(&map->copied_lock);
		if (dropped) {
			dtape_map_shared_descriptor_release(snapshot);
		}
		dtape_map_shared_descriptor_release(snapshot);
		return NULL;
	}

	snapshot = dtape_snapshot_create(map, address, size);
	if (!snapshot) {
		return NULL;
	}

	dtape_mutex_lock(&map->copied_lock);
	range = dtape_find_copied_range_locked(map, origin, size);
	if (range && !range->snapshot) {
		dtape_map_shared_descriptor_retain(snapshot);
		range->snapshot = snapshot;
	}
	dtape_mutex_unlock(&map->copied_lock);
	return snapshot;
};

// Gives a locked entry whose contents are a snapshot memory of its own, if it can be written through a shared mapping.
static kern_return_t dtape_memory_entry_make_writable(vm_named_entry_t entry) {
	dtape_map_shared_descriptor_t* snapshot = entry->dtape_descriptor;
	void* contents = NULL;

	if (!snapshot || !snapshot->sealed || !(entry->protection & VM_PROT_WRITE)) {
		return KERN_SUCCESS;
	}

	dtape_map_shared_descriptor_t* own = dtape_memory_entry_descriptor_create(snapshot->size, &contents);
	if (!own) {
		return KERN_RESOURCE_SHORTAGE;
	}
	ssize_t copied = pread(snapshot->memfd, contents, snapshot->size, 0);
	munmap(contents, snapshot->size);
	if (copied != (ssize_t)snapshot->size) {
		dtape_map_shared_descriptor_release(own);
		return KERN_RESOURCE_SHORTAGE;
	}
	entry->dtape_descriptor = own;
	dtape_map_shared_descriptor_release(snapshot);
	return KERN_SUCCESS;
};

// A host mapping can begin inside a shared descriptor, for example after mprotect
// splits the mapping or a caller maps only part of a named entry.
static dtape_map_shared_descriptor_t* dtape_descriptor_for_region(
		const dtape_memory_region_info_t* region, uintptr_t address, size_t size,
		uint64_t* byte_offset) {
	if (!region->shared || address < region->start_address)
		return NULL;

	uint64_t relative = address - region->start_address;
	if (relative > UINT64_MAX - region->map_offset)
		return NULL;

	uint64_t offset = region->map_offset + relative;
	dtape_map_shared_descriptor_t* descriptor =
		dtape_map_shared_descriptor_find(region->device, region->inode);
	if (!descriptor)
		return NULL;
	if (offset > descriptor->size || size > descriptor->size - offset) {
		dtape_map_shared_descriptor_release(descriptor);
		return NULL;
	}

	*byte_offset = offset;
	return descriptor;
};

// the VM_PROT_* bits of the protection of a region as the task's memory hooks report it
static vm_prot_t dtape_prot_from_region(int protection) {
	vm_prot_t prot = VM_PROT_NONE;
	if (protection & dtape_memory_protection_read) {
		prot |= VM_PROT_READ;
	}
	if (protection & dtape_memory_protection_write) {
		prot |= VM_PROT_WRITE;
	}
	if (protection & dtape_memory_protection_execute) {
		prot |= VM_PROT_EXECUTE;
	}
	return prot;
};

static int dtape_linux_protection(vm_prot_t protection) {
	int prot = 0;
	if (protection & VM_PROT_READ) {
		prot |= PROT_READ;
	}
	if (protection & VM_PROT_WRITE) {
		prot |= PROT_WRITE;
	}
	if (protection & VM_PROT_EXECUTE) {
		prot |= PROT_EXEC;
	}
	return prot;
};

static kern_return_t dtape_share_range_in_pieces(vm_map_t map, uintptr_t start, uintptr_t end, vm_prot_t* common_protection, dtape_memory_entry_pieces_t** out_pieces);

// The rights that every host mapping of a range grants, or an error if a part of the range is not mapped; Example (#bybylang): fn range_rights(map, at, end) { rights = ALL; while at < end { r = map.region(at); rights &= r.rights; at = r.end }; rights }
static kern_return_t dtape_range_protection(vm_map_t map, uint64_t at, uint64_t end, vm_prot_t* common_protection) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	*common_protection = VM_PROT_ALL;
	while (at < end) {
		dtape_memory_region_info_t region;
		if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, at, &region) || region.start_address > at) {
			return KERN_INVALID_ADDRESS;
		}
		uint64_t region_end = region.start_address + region.page_count * page_size;
		if (region_end <= at) {
			return KERN_INVALID_ADDRESS;
		}
		*common_protection &= dtape_prot_from_region(region.protection);
		at = region_end;
	}
	return KERN_SUCCESS;
};

/*
 * Named entries made here are backed by a memfd (a dtape_map_shared_descriptor_t held by the entry), or by several
 * (dtape_memory_entry_pieces_t) for a MAP_MEM_VM_SHARE entry of a range with more than one host mapping.
 * Every mapping of the entry (mach_vm_map_external) maps that memfd shared, so all tasks that map it
 * see the same pages. Submaps, pagers and caching modes are not supported.
 */
kern_return_t _mach_make_memory_entry(vm_map_t target_map, memory_object_size_t* size, memory_object_offset_t offset, vm_prot_t permission, ipc_port_t* object_handle, ipc_port_t parent_handle) {
	const uint64_t page_mask = sysconf(_SC_PAGESIZE) - 1;
	kern_return_t kr = KERN_SUCCESS;
	dtape_map_shared_descriptor_t* descriptor = NULL;
	vm_named_entry_t parent_entry = dtape_memory_entry_from_port(parent_handle);
	vm_named_entry_t user_entry = NULL;
	ipc_port_t user_handle = IP_NULL;
	vm_prot_t protections = permission & VM_PROT_ALL;
	bool mask_protections = (permission & VM_PROT_IS_MASK) != 0;
	bool use_data_addr = (permission & MAP_MEM_USE_DATA_ADDR) != 0;
	uint64_t entry_offset = 0;
	uint64_t offset_in_page = 0;
	uint64_t map_start;
	uint64_t map_size;
	void* staged = NULL;
	dtape_memory_entry_pieces_t* pieces = NULL;

	if ((permission & MAP_MEM_FLAGS_MASK) & ~MAP_MEM_FLAGS_ALL) {
		// unknown flags are rejected for forward compatibility, like XNU does
		return KERN_INVALID_VALUE;
	}

	if (permission & MAP_MEM_4K_DATA_ADDR) {
		// 4K-compatible data addresses are only meaningful on 16K-page systems
		return KERN_NOT_SUPPORTED;
	}

	if (offset + *size < offset) {
		return KERN_INVALID_ARGUMENT;
	}

	if (permission & MAP_MEM_ONLY) {
		// only changes the caching mode of an existing entry, which has no meaning here
		if (use_data_addr || !parent_entry) {
			return KERN_INVALID_ARGUMENT;
		}
		*object_handle = IP_NULL;
		return KERN_SUCCESS;
	}

	if (dtape_memory_entry_has_pieces(parent_handle) &&
	    !(permission & (MAP_MEM_NAMED_CREATE | MAP_MEM_VM_COPY | MAP_MEM_VM_SHARE | MAP_MEM_NAMED_REUSE))) {
		// such an entry has no single object that a part of it could share (XNU doesn't support it either)
		return KERN_INVALID_ARGUMENT;
	}

	if (permission & MAP_MEM_NAMED_CREATE) {
		if (use_data_addr) {
			return KERN_INVALID_ARGUMENT;
		}
		if ((permission & MAP_MEM_PURGABLE) && !(permission & VM_PROT_WRITE)) {
			return KERN_INVALID_ARGUMENT;
		}

		map_start = offset & ~page_mask;
		map_size = ((offset + *size + page_mask) & ~page_mask) - map_start;
		if (map_size == 0) {
			*size = 0;
			*object_handle = IP_NULL;
			return KERN_SUCCESS;
		}

		// a new memfd is zero-filled, like a new VM object.
		// MAP_MEM_PURGABLE entries are never purged (nothing here can purge memory).
		descriptor = dtape_memory_entry_descriptor_create(map_size, NULL);
		if (!descriptor) {
			return KERN_RESOURCE_SHORTAGE;
		}
	} else if (parent_entry && !(permission & (MAP_MEM_VM_COPY | MAP_MEM_VM_SHARE | MAP_MEM_NAMED_REUSE))) {
		// a sub-range of an existing entry, sharing its object
		named_entry_lock(parent_entry);
		if (use_data_addr) {
			if (offset + *size + parent_entry->data_offset > parent_entry->size) {
				kr = KERN_INVALID_ARGUMENT;
			}
			map_start = (offset + parent_entry->data_offset) & ~page_mask;
			offset_in_page = offset + parent_entry->data_offset - map_start;
			map_size = ((offset + parent_entry->data_offset + *size + page_mask) & ~page_mask) - map_start;
		} else {
			map_start = offset & ~page_mask;
			map_size = ((offset + *size + page_mask) & ~page_mask) - map_start;
			if (offset + map_size > parent_entry->size) {
				kr = KERN_INVALID_ARGUMENT;
			}
		}
		if (mask_protections) {
			protections &= parent_entry->protection;
		}
		if (kr == KERN_SUCCESS && (protections & parent_entry->protection) != protections) {
			kr = KERN_PROTECTION_FAILURE;
		}
		entry_offset = parent_entry->offset + map_start;
		if (kr == KERN_SUCCESS) {
			// both entries show what is written through either
			kr = dtape_memory_entry_make_writable(parent_entry);
		}
		if (kr == KERN_SUCCESS) {
			descriptor = parent_entry->dtape_descriptor;
			dtape_map_shared_descriptor_retain(descriptor);
		}
		named_entry_unlock(parent_entry);
		if (kr != KERN_SUCCESS) {
			return kr;
		}
	} else {
		// an entry for a range of the target map's memory
		dtape_memory_region_info_t region_info;
		vm_prot_t region_protection = VM_PROT_NONE;

		if (target_map == VM_MAP_NULL) {
			return KERN_INVALID_TASK;
		}

		map_start = offset & ~page_mask;
		map_size = ((offset + *size + page_mask) & ~page_mask) - map_start;
		offset_in_page = use_data_addr ? offset - map_start : 0;
		if (map_size == 0) {
			return KERN_INVALID_ARGUMENT;
		}

		if (!dtape_hooks->task_get_memory_region_info(target_map->dtape_task->context, map_start, &region_info) ||
		    region_info.start_address > map_start) {
			return KERN_INVALID_ADDRESS;
		}
		region_protection = dtape_prot_from_region(region_info.protection);

		uint64_t region_end = region_info.start_address + region_info.page_count * (page_mask + 1);
		if (region_end < map_start + map_size) {
			if (permission & (MAP_MEM_VM_COPY | MAP_MEM_VM_SHARE)) {
				// the entry covers the whole range, so every part of it has to grant the rights
				kr = dtape_range_protection(target_map, map_start, map_start + map_size, &region_protection);
				if (kr != KERN_SUCCESS) {
					return kr;
				}
			} else {
				// without these flags the entry stands for one object: XNU ends it with the first mapping of the range
				// and returns the size that it covers
				map_size = region_end - map_start;
			}
		}
		if (region_protection == VM_PROT_NONE) {
			return KERN_PROTECTION_FAILURE;
		}
		if (permission & MAP_MEM_VM_COPY) {
			// QUIRK: the entry holds a copy, so it grants everything that was asked for, whatever the task may do with its own
			// memory, and VM_PROT_IS_MASK takes nothing away. Not documented. Evidence: black-box observation on
			// macOS 10.14.4, 26.7.3 and 27.3 (tier 2).
			// Test: test_quirk_copy_entry_rights (tests/memory-entry-copy.c)
			if (!(region_protection & VM_PROT_READ)) {
				return KERN_PROTECTION_FAILURE;
			}
		} else {
			if (mask_protections) {
				protections &= region_protection;
			}
			if ((protections & region_protection) != protections) {
				return KERN_PROTECTION_FAILURE;
			}
		}

		if ((permission & MAP_MEM_VM_SHARE) && !(permission & MAP_MEM_VM_COPY) && region_end < map_start + map_size) {
			vm_prot_t common_protection;
			kr = dtape_share_range_in_pieces(target_map, map_start, map_start + map_size, &common_protection, &pieces);
			if (kr != KERN_SUCCESS) {
				return kr;
			}
			// another thread may have changed the protection since it was checked above
			if (mask_protections) {
				protections &= common_protection;
			}
			if (common_protection == VM_PROT_NONE || (protections & common_protection) != protections) {
				dtape_memory_entry_pieces_destroy(pieces);
				return KERN_PROTECTION_FAILURE;
			}
			goto make_entry;
		}

		if (!(permission & MAP_MEM_VM_COPY)) {
			// A range that is a mapping of a descriptor's memfd (an entry mapped by mach_vm_map or a range
			// shared by mach_vm_remap, here or in the task this one was forked from) is shared through that
			// object, at the offset the mapping has in it.
			descriptor = dtape_descriptor_for_region(&region_info, map_start, map_size, &entry_offset);
		}

		if (!descriptor && !(permission & MAP_MEM_VM_COPY) && region_info.shared && dtape_hooks->task_open_mapped_file) {
			// A range that is a shared mapping of a file or shared memory object the server has not seen, and that the task holds a
			// descriptor for, is shared through that object: the entry names the object, at the offset the range has in it, instead of
			// a snapshot of the range's contents. (Anonymous shared memory has no descriptor and keeps the snapshot.)
			uint64_t object_size = 0;
			int fd = dtape_hooks->task_open_mapped_file(target_map->dtape_task->context, region_info.device, region_info.inode, (region_protection & VM_PROT_WRITE) != 0, &object_size);
			if (fd >= 0) {
				uint64_t object_offset = region_info.map_offset + (map_start - region_info.start_address);
				dtape_map_shared_descriptor_t* adopted = dtape_map_shared_descriptor_create(fd, object_size);
				if (!adopted) {
					close(fd);
				} else if (object_offset + map_size > object_size) {
					dtape_map_shared_descriptor_release(adopted);
				} else {
					descriptor = adopted;
					entry_offset = object_offset;
				}
			}
		}

		if (!descriptor && !(permission & MAP_MEM_VM_COPY)) {
			// a range that is already shared (by mach_vm_remap) is shared through its existing object
			dtape_map_shared_entry_t* existing[8];
			size_t existing_count;

			dtape_map_sweep_shared_entries(target_map, map_start, map_size);
			dtape_mutex_lock(&target_map->shared_entry_lock);
			existing_count = dtape_map_find_shared_entries_locked(target_map, map_start, map_size, existing, sizeof(existing) / sizeof(*existing));
			for (size_t i = 0; i < existing_count; ++i) {
				dtape_map_shared_entry_t* candidate = existing[i];
				if (candidate->address + candidate->size <= map_start || candidate->address >= map_start + map_size) {
					// only adjacent
					continue;
				}
				if (candidate->address <= map_start && candidate->address + candidate->size >= map_start + map_size) {
					descriptor = candidate->descriptor;
					dtape_map_shared_descriptor_retain(descriptor);
					entry_offset = candidate->page_offset * (page_mask + 1) + (map_start - candidate->address);
				} else {
					kr = KERN_NOT_SUPPORTED;
				}
				break;
			}
			dtape_mutex_unlock(&target_map->shared_entry_lock);
			if (kr != KERN_SUCCESS) {
				return kr;
			}
		}

		if ((permission & MAP_MEM_VM_COPY) && map_size >= DTAPE_COPY_SNAPSHOT_MIN && map_size <= DTAPE_COPY_SNAPSHOT_MAX) {
			descriptor = dtape_copied_range_snapshot(target_map, map_start, map_size);
		}

		if (!descriptor) {
			descriptor = dtape_memory_entry_descriptor_create(map_size, &staged);
			if (!descriptor) {
				return KERN_RESOURCE_SHORTAGE;
			}

			kr = copyinmap(target_map, map_start, staged, map_size);
			if (kr != KERN_SUCCESS) {
				goto out;
			}

			if (!(permission & MAP_MEM_VM_COPY) && !region_info.shared) {
				// The entry shares the range with the task, so the task's pages are replaced
				// by a shared mapping of the entry's object, keeping their contents and protection.
				// Like the race in mach_vm_remap_external_shared(), writes by other threads between
				// the copy above and this replacement are lost.
				//
				// Pages extracted into a named entry are inherited shared, not copied, across fork:
				// the child maps the same memfd.
				//
				// A range that is already a shared host mapping (a file, or a mapping of another
				// named entry) keeps its mapping, and the entry gets a snapshot of its contents
				// (unless the task holds a descriptor for the file: see above).
				if (dtape_hooks->task_map_file(target_map->dtape_task->context, descriptor->memfd, map_size / (page_mask + 1), dtape_linux_protection(region_protection), map_start, 0, dtape_memory_flag_fixed | dtape_memory_flag_overwrite) != map_start) {
					// The mapping may still have been made (e.g. when the call to map it was interrupted by a signal
					// and the request is restarted after it). Keep the object until this thread's next message is sent,
					// so that a new request for the range finds it through that mapping (see above)
					// instead of making an entry that doesn't share the task's memory.
					dtape_thread_t* dthread = dtape_thread_for_xnu_thread(current_thread());
					if (dthread) {
						dtape_thread_release_kept_descriptor(dthread);
						dthread->kept_descriptor = descriptor;
						descriptor = NULL;
					}
					kr = KERN_FAILURE;
					goto out;
				}

				// The task now maps the entry's object over the range, and keeps mapping it after the entry and
				// every mapping of the entry are gone. Record the range as a shared entry of the task, as
				// mach_vm_remap() does for its source, so that the object stays known while the task maps it: a
				// later entry or remap of the range then shares it again instead of taking a snapshot of it.
				// (If the record can't be allocated, such a later request gets the snapshot.)
				dtape_map_shared_entry_t* source_entry = dtape_map_shared_entry_create(map_start, map_size, 0, descriptor);
				if (source_entry) {
					dtape_map_insert_shared_entry(target_map, source_entry);
				}
			}
		}
	}

make_entry:
	kr = mach_memory_entry_allocate(&user_entry, &user_handle);
	if (kr != KERN_SUCCESS) {
		goto out;
	}

	user_entry->dtape_descriptor = descriptor;
	descriptor = NULL; // the entry now owns the reference
	user_entry->dtape_pieces = pieces;
	pieces = NULL;
	user_entry->size = map_size;
	user_entry->offset = entry_offset;
	user_entry->data_offset = offset_in_page;
	user_entry->protection = protections;
	user_entry->internal = (permission & MAP_MEM_NAMED_CREATE) != 0;

	*size = map_size - offset_in_page;
	*object_handle = user_handle;

out:
	if (staged) {
		munmap(staged, map_size);
	}
	if (descriptor) {
		dtape_map_shared_descriptor_release(descriptor);
	}
	if (pieces) {
		dtape_memory_entry_pieces_destroy(pieces);
	}
	return kr;
};

kern_return_t dtape_thread_reserve_region(vm_map_t map, const void* key, vm_size_t size) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(current_thread());
	if (!thread || map == kernel_map) {
		return KERN_INVALID_ARGUMENT;
	}

	for (size_t i = 0; i < thread->reserved_region_count; ++i) {
		if (thread->reserved_regions[i].key == key && thread->reserved_regions[i].size == size) {
			// reserved by an earlier attempt to receive the same message
			return KERN_SUCCESS;
		}
	}

	struct dtape_reserved_region* regions = realloc(thread->reserved_regions, (thread->reserved_region_count + 1) * sizeof(*regions));
	if (!regions) {
		return KERN_RESOURCE_SHORTAGE;
	}
	thread->reserved_regions = regions;

	// an earlier attempt to receive this message may have been interrupted while the memory was being mapped.
	// the client still mapped it; take that memory, so that every attempt gets further even if each one is interrupted
	size_t page_count = dtape_byte_count_to_page_count_round_up(size);
	uintptr_t address = 0;
	if (map->dtape_task == dtape_task_for_thread(thread)) {
		address = dtape_hooks->current_thread_take_stale_mapping(page_count * sysconf(_SC_PAGESIZE));
	}
	if (address == 0) {
		address = dtape_hooks->task_allocate_pages(map->dtape_task->context, page_count, PROT_READ | PROT_WRITE, 0, 0);
	}
	if (address == 0) {
		return KERN_RESOURCE_SHORTAGE;
	}

	regions[thread->reserved_region_count].key = key;
	regions[thread->reserved_region_count].address = address;
	regions[thread->reserved_region_count].size = size;
	++thread->reserved_region_count;
	return KERN_SUCCESS;
};

uintptr_t dtape_thread_take_reserved_region(const void* key) {
	dtape_thread_t* thread = dtape_thread_for_xnu_thread(current_thread());
	if (!thread) {
		return 0;
	}

	for (size_t i = 0; i < thread->reserved_region_count; ++i) {
		if (thread->reserved_regions[i].key == key) {
			uintptr_t address = thread->reserved_regions[i].address;
			thread->reserved_regions[i] = thread->reserved_regions[--thread->reserved_region_count];
			return address;
		}
	}
	return 0;
};

void dtape_thread_release_reserved_regions(dtape_thread_t* thread, vm_map_t map) {
	if (map) {
		for (size_t i = 0; i < thread->reserved_region_count; ++i) {
			uintptr_t address = thread->reserved_regions[i].address;
			vm_map_remove(map, address, vm_map_round_page(address + thread->reserved_regions[i].size, VM_MAP_PAGE_MASK(map)), 0);
		}
	}
	free(thread->reserved_regions);
	thread->reserved_regions = NULL;
	thread->reserved_region_count = 0;
};

void dtape_thread_release_kept_descriptor(dtape_thread_t* thread) {
	dtape_map_shared_descriptor_t* descriptor = thread->kept_descriptor;
	thread->kept_descriptor = NULL;
	if (descriptor) {
		dtape_map_shared_descriptor_release(descriptor);
	}
};

kern_return_t mach_memory_entry_access_tracking(ipc_port_t entry_port, int* access_tracking, uint32_t* access_tracking_reads, uint32_t* access_tracking_writes) {
	if (!is_named_entry_port(entry_port)) {
		return KERN_INVALID_ARGUMENT;
	}

	// access tracking is not available (as on release XNU kernels)
	return KERN_NOT_SUPPORTED;
};

#ifndef VM_LEDGER_TAG_UNCHANGED
#define VM_LEDGER_TAG_UNCHANGED ((int)-1) // newer SDKs; this tree's imported headers lack it
#endif

kern_return_t mach_memory_entry_ownership(ipc_port_t entry_port, task_t owner, int ledger_tag, int ledger_flags) {
	if (ledger_flags & ~VM_LEDGER_FLAGS) {
		return KERN_INVALID_ARGUMENT;
	}
	// VM_LEDGER_TAG_UNCHANGED (-1, defined in the public <mach/vm_statistics.h> of newer SDKs) keeps the tag and
	// changes only the owner. VM_LEDGER_TAG_NONE is accepted too.
	if (ledger_tag != VM_LEDGER_TAG_NONE && ledger_tag != VM_LEDGER_TAG_UNCHANGED && (ledger_tag < 0 || ledger_tag > VM_LEDGER_TAG_MAX)) {
		return KERN_INVALID_ARGUMENT;
	}
	if (!is_named_entry_port(entry_port)) {
		return KERN_INVALID_ARGUMENT;
	}

	// there are no memory ledgers; ownership has no observable effect
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t mach_memory_entry_purgable_control(ipc_port_t entry_port, vm_purgable_t control, int* state) {
	// XNU answers a port that is not a named entry with KERN_INVALID_ARGUMENT,
	// and so does every control (GET_STATE included) on a non-purgeable object;
	// neither kind of entry exists here
	return KERN_INVALID_ARGUMENT;
};

kern_return_t mach_memory_info(host_priv_t host, mach_zone_name_array_t* namesp, mach_msg_type_number_t* namesCntp, mach_zone_info_array_t* infop, mach_msg_type_number_t* infoCntp, mach_memory_info_array_t* memoryInfop, mach_msg_type_number_t* memoryInfoCntp) {
	// guest-reachable through MIG.
	// No zone allocator here; XNU answers this way when its zone info is unavailable to the caller.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_FAILURE;
};

kern_return_t mach_memory_object_memory_entry(host_t host, boolean_t internal, vm_size_t size, vm_prot_t permission, memory_object_t pager, ipc_port_t* entry_handle) {
	// guest-reachable through MIG.
	// There are no pagers (convert_port_to_memory_object() gives none); mach_make_memory_entry_64() makes entries.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	if (pager != MEMORY_OBJECT_NULL || !internal) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe("anonymous entry without a map");
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_memory_object_memory_entry_64(host_t host, boolean_t internal, vm_object_offset_t size, vm_prot_t permission, memory_object_t pager, ipc_port_t* entry_handle) {
	// guest-reachable through MIG.
	// There are no pagers (convert_port_to_memory_object() gives none); mach_make_memory_entry_64() makes entries.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	if (pager != MEMORY_OBJECT_NULL || !internal) {
		return KERN_INVALID_ARGUMENT;
	}
	dtape_stub_safe("anonymous entry without a map");
	return KERN_NOT_SUPPORTED;
};

void pmap_require(pmap_t pmap) {
	dtape_stub_safe();
};

kern_return_t vm_allocate_cpm(host_priv_t host_priv, vm_map_t map, vm_address_t* addr, vm_size_t size, int flags) {
	// guest-reachable through MIG.
	// XNU builds without VM_CPM answer KERN_FAILURE.
	return KERN_FAILURE;
};

kern_return_t vm32_mapped_pages_info(vm_map_t map, page_address_array_t* pages, mach_msg_type_number_t* pages_count) {
	// guest-reachable through MIG.
	// XNU without MACH_VM_DEBUG.
	return KERN_FAILURE;
};

kern_return_t vm32_region_info(vm_map_t map, vm32_offset_t address, vm_info_region_t* regionp, vm_info_object_array_t* objectsp, mach_msg_type_number_t* objectsCntp) {
	// guest-reachable through MIG.
	// XNU without MACH_VM_DEBUG.
	return KERN_FAILURE;
};

kern_return_t vm32_region_info_64(vm_map_t map, vm32_offset_t address, vm_info_region_64_t* regionp, vm_info_object_array_t* objectsp, mach_msg_type_number_t* objectsCntp) {
	// guest-reachable through MIG.
	// XNU without MACH_VM_DEBUG.
	return KERN_FAILURE;
};

memory_object_t convert_port_to_memory_object(mach_port_t port) {
	// called by the mach_memory_object_memory_entry(_64) MIG routines for their pager argument.
	// There are no memory object (pager) ports here.
	return MEMORY_OBJECT_NULL;
};

kern_return_t mach_vm_behavior_set(vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, vm_behavior_t new_behavior) {
	// guest-reachable through MIG.
	// The hints are only advice (Linux pages them as it likes); accepted after XNU's argument checks.
	if (map == VM_MAP_NULL || start + size < start) {
		return KERN_INVALID_ARGUMENT;
	}
	if (size == 0) {
		return KERN_SUCCESS;
	}
	switch (new_behavior) {
		case VM_BEHAVIOR_DEFAULT: case VM_BEHAVIOR_RANDOM: case VM_BEHAVIOR_SEQUENTIAL: case VM_BEHAVIOR_RSEQNTL:
		case VM_BEHAVIOR_ZERO_WIRED_PAGES: case VM_BEHAVIOR_WILLNEED: case VM_BEHAVIOR_DONTNEED: case VM_BEHAVIOR_FREE:
		case VM_BEHAVIOR_REUSABLE: case VM_BEHAVIOR_REUSE: case VM_BEHAVIOR_CAN_REUSE: case VM_BEHAVIOR_PAGEOUT:
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t mach_vm_inherit(vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, vm_inherit_t new_inheritance) {
	// Inheritance is not tracked: a Darling fork is a Linux fork, which copies private mappings. VM_INHERIT_COPY
	// is therefore what every mapping already does and is accepted (after XNU's argument checks); sharing the
	// range with a child, or leaving it out of the child, cannot be done and is refused rather than ignored.
	if (map == VM_MAP_NULL || start + size < start || new_inheritance > VM_INHERIT_LAST_VALID) {
		return KERN_INVALID_ARGUMENT;
	}
	return new_inheritance == VM_INHERIT_COPY ? KERN_SUCCESS : KERN_NOT_SUPPORTED;
};

kern_return_t mach_vm_machine_attribute(vm_map_t map, mach_vm_address_t addr, mach_vm_size_t size, vm_machine_attribute_t attribute, vm_machine_attribute_val_t* value) {
	// guest-reachable through MIG.
	// x86 keeps caches coherent: XNU's pmap_attribute() on Intel answers KERN_INVALID_ARGUMENT for everything but
	// MATTR_CACHE, which needs no work.
	if (map == VM_MAP_NULL || addr + size < addr) {
		return KERN_INVALID_ADDRESS;
	}
	if (attribute == MATTR_CACHE) {
		return KERN_SUCCESS;
	}
	return KERN_INVALID_ARGUMENT;
};

// maps `page_count` pages in the task: anonymous memory if `descriptor` is NULL, otherwise its memfd from `page_offset`
// (shared, or copy-on-write with dtape_memory_flag_private)
static uintptr_t dtape_task_map_pages(vm_map_t map, dtape_map_shared_descriptor_t* descriptor, uint64_t page_count, int prot, uintptr_t address, uint64_t page_offset, dtape_memory_flags_t flags) {
	if (descriptor) {
		if ((flags & dtape_memory_flag_readonly_backing) || (descriptor->sealed && !(flags & dtape_memory_flag_private))) {
			// A shared Linux mapping of a writable fd permits mprotect to add write
			// access later. Reopen the same object without granting that right.
			char path[sizeof("/proc/self/fd/2147483647")];
			snprintf(path, sizeof(path), "/proc/self/fd/%d", descriptor->memfd);
			int fd = open(path, LINUX_O_RDONLY | LINUX_O_CLOEXEC);
			if (fd < 0)
				return 0;
			uintptr_t mapped = dtape_hooks->task_map_file(map->dtape_task->context, fd, page_count, prot,
				address, page_offset, flags & ~dtape_memory_flag_readonly_backing);
			close(fd);
			return mapped;
		}
		return dtape_hooks->task_map_file(map->dtape_task->context, descriptor->memfd, page_count, prot, address, page_offset, flags);
	} else {
		return dtape_hooks->task_allocate_pages(map->dtape_task->context, page_count, prot, address, flags);
	}
};

// Maps the pages of an entry that is made of pieces: its objects, shared, or a private copy of their contents; Example (#bybylang): fn map_pieces(map, at, pieces, offset, size, copy) { for p in pieces.within(offset, size) { copy ? write(at + p.at, p.bytes) : map(at + p.at, p.object) } }
static kern_return_t dtape_map_entry_pieces(vm_map_t target_map, mach_vm_offset_t* address, uint64_t size, mach_vm_offset_t mask, int flags,
		const dtape_memory_entry_pieces_t* pieces, uint64_t offset, bool copy, vm_prot_t cur_protection, vm_prot_t max_protection) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	const int prot = dtape_linux_protection(cur_protection);
	const dtape_memory_flags_t map_flags = dtape_memory_flag_fixed | dtape_memory_flag_overwrite |
		((max_protection & VM_PROT_WRITE) ? dtape_memory_flag_none : dtape_memory_flag_readonly_backing);
	mach_vm_offset_t destination = *address;
	uint64_t piece_start = 0;

	// one range for all of them: the pages that a copy is written to, or a reservation that the objects replace
	kern_return_t kr = mach_vm_map_external(target_map, &destination, size, mask, flags & (VM_FLAGS_ANYWHERE | VM_FLAGS_OVERWRITE), IP_NULL, 0, FALSE,
		copy ? (VM_PROT_READ | VM_PROT_WRITE) : VM_PROT_NONE, VM_PROT_ALL, VM_INHERIT_DEFAULT);
	if (kr != KERN_SUCCESS) {
		return kr;
	}

	for (size_t i = 0; i < pieces->count && kr == KERN_SUCCESS; ++i) {
		const dtape_memory_entry_piece_t* piece = &pieces->pieces[i];
		// the part of the piece that the request covers; Example (#bybylang): from, to = max(piece.start, offset), min(piece.end, offset + size)
		uint64_t from = piece_start > offset ? piece_start : offset;
		uint64_t to = piece_start + piece->size < offset + size ? piece_start + piece->size : offset + size;
		// where that part is in the piece's object; Example (#bybylang): at = piece.offset + (from - piece.start)
		uint64_t object_offset = piece->page_offset * page_size + (from - piece_start);
		piece_start += piece->size;
		if (from >= to) {
			continue;
		}

		uintptr_t target = destination + (from - offset);
		if (!copy) {
			if (dtape_task_map_pages(target_map, piece->descriptor, (to - from) / page_size, prot, target, object_offset / page_size, map_flags) != target) {
				kr = KERN_FAILURE;
			}
			continue;
		}

		void* contents = mmap(NULL, to - from, PROT_READ, MAP_PRIVATE, piece->descriptor->memfd, object_offset);
		if (contents == MAP_FAILED) {
			kr = KERN_RESOURCE_SHORTAGE;
			continue;
		}
		if (!dtape_hooks->task_write_memory(target_map->dtape_task->context, target, contents, to - from)) {
			kr = KERN_FAILURE;
		}
		munmap(contents, to - from);
	}

	if (kr == KERN_SUCCESS && copy && prot != (PROT_READ | PROT_WRITE) &&
	    dtape_hooks->task_change_protection(target_map->dtape_task->context, destination, size / page_size, prot, false) != 0) {
		kr = KERN_FAILURE;
	}
	if (kr != KERN_SUCCESS) {
		dtape_hooks->task_free_pages(target_map->dtape_task->context, destination, size / page_size);
		return kr;
	}
	*address = destination;
	return KERN_SUCCESS;
};

kern_return_t mach_vm_map_external(vm_map_t target_map, mach_vm_offset_t* address, mach_vm_size_t initial_size, mach_vm_offset_t mask, int flags, ipc_port_t port, vm_object_offset_t offset, boolean_t copy, vm_prot_t cur_protection, vm_prot_t max_protection, vm_inherit_t inheritance) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	const uint64_t page_mask = page_size - 1;
	bool mask_cur_protection = (cur_protection & VM_PROT_IS_MASK) != 0;
	bool mask_max_protection = (max_protection & VM_PROT_IS_MASK) != 0;
	dtape_map_shared_descriptor_t* descriptor = NULL;
	dtape_memory_entry_pieces_t* pieces = NULL;
	uint64_t object_offset = 0;
	kern_return_t kr = KERN_SUCCESS;

	cur_protection &= ~VM_PROT_IS_MASK;
	max_protection &= ~VM_PROT_IS_MASK;

	if (target_map == VM_MAP_NULL || address == NULL || (flags & ~VM_FLAGS_USER_MAP) ||
	    (cur_protection & ~VM_PROT_ALL) || (max_protection & ~VM_PROT_ALL) ||
	    inheritance > VM_INHERIT_LAST_VALID || initial_size == 0) {
		return KERN_INVALID_ARGUMENT;
	}

	if (flags & VM_FLAGS_RETURN_4K_DATA_ADDR) {
		// only meaningful on 16K-page systems
		return KERN_NOT_SUPPORTED;
	}

	// The inheritance is not recorded: every mapping is inherited across fork the way Linux does it,
	// i.e. anonymous memory is copied and named-entry memory is shared.
	// VM_FLAGS_PURGABLE memory is never purged (nothing here can purge memory).
	// VM_FLAGS_TPRO is otherwise accepted and has no further effect: the mapping stays as requested.
	if ((flags & VM_FLAGS_TPRO) &&
	    ((max_protection & (VM_PROT_READ | VM_PROT_WRITE)) != (VM_PROT_READ | VM_PROT_WRITE) || !(cur_protection & VM_PROT_READ))) {
		return KERN_PROTECTION_FAILURE;
	}

	if (IP_VALID(port)) {
		vm_named_entry_t entry;

		if (ip_kotype(port) != IKOT_NAMED_ENTRY) {
			// memory object (pager) ports are not supported
			return KERN_INVALID_OBJECT;
		}

		entry = (vm_named_entry_t)ip_get_kobject(port);

		named_entry_lock(entry);
		if (!entry->dtape_descriptor && !entry->dtape_pieces) {
			kr = KERN_INVALID_OBJECT;
		} else {
			if (flags & VM_FLAGS_RETURN_DATA_ADDR) {
				offset += entry->data_offset;
			}
			if (mask_max_protection) {
				max_protection &= entry->protection;
			}
			if (mask_cur_protection) {
				cur_protection &= entry->protection;
			}
			// XNU refuses rights the entry does not grant (e.g. writable mappings of a read-only entry)
			if ((entry->protection & max_protection) != max_protection ||
			    (entry->protection & cur_protection) != cur_protection) {
				kr = KERN_INVALID_RIGHT;
			} else if (offset + initial_size < offset || entry->size < offset + initial_size) {
				kr = KERN_INVALID_ARGUMENT;
			} else if (entry->dtape_pieces) {
				// the entry may go away once it is unlocked, so its pieces are copied and their objects kept
				const dtape_memory_entry_pieces_t* own = entry->dtape_pieces;
				// a list with room for its pieces; Example (#bybylang): pieces = copy(entry.pieces)
				size_t bytes = sizeof(*own) + own->count * sizeof(own->pieces[0]);
				pieces = malloc(bytes);
				if (!pieces) {
					kr = KERN_RESOURCE_SHORTAGE;
				} else {
					memcpy(pieces, own, bytes);
					for (size_t i = 0; i < pieces->count; ++i) {
						dtape_map_shared_descriptor_retain(pieces->pieces[i].descriptor);
					}
				}
			} else if (copy || (kr = dtape_memory_entry_make_writable(entry)) == KERN_SUCCESS) {
				descriptor = entry->dtape_descriptor;
				dtape_map_shared_descriptor_retain(descriptor);
				object_offset = entry->offset + offset;
			}
		}
		named_entry_unlock(entry);

		if (kr != KERN_SUCCESS) {
			return kr;
		}
	}

	if (pieces) {
		// whole pages, as below; Example (#bybylang): first = offset & ~page_mask; size = round_up(offset + size) - first
		uint64_t first = offset & ~page_mask;
		kr = (initial_size > UINT64_MAX - offset - page_mask) ? KERN_INVALID_ARGUMENT :
			dtape_map_entry_pieces(target_map, address, ((offset + initial_size + page_mask) & ~page_mask) - first, mask, flags, pieces, first, copy, cur_protection, max_protection);
		dtape_memory_entry_pieces_destroy(pieces);
		if (kr == KERN_SUCCESS && (flags & VM_FLAGS_RETURN_DATA_ADDR)) {
			*address += offset & page_mask;
		}
		return kr;
	}

	uint64_t offset_in_page = object_offset & page_mask;
	if (initial_size > UINT64_MAX - offset_in_page - page_mask) {
		if (descriptor) {
			dtape_map_shared_descriptor_release(descriptor);
		}
		return KERN_INVALID_ARGUMENT;
	}
	uint64_t page_count = (offset_in_page + initial_size + page_mask) / page_size;
	uint64_t page_offset = object_offset / page_size;
	int prot = dtape_linux_protection(cur_protection);
	uintptr_t mapped = 0;

	// A copy of an entry (copy TRUE) is private memory that starts with the entry's contents, the way macOS maps
	// it copy-on-write: anonymous pages, writable while the contents are put in, then given the protection asked
	// for. Later changes on either side are not seen by the other. (Crash reporters map pages of the crashed task
	// this way, to read the pages of an image.) If the contents of the entry can't change any more, its own pages are
	// mapped copy-on-write instead.
	bool copy_on_write = copy && descriptor && descriptor->sealed &&
		page_offset * page_size <= descriptor->size && page_count * page_size <= descriptor->size - page_offset * page_size;
	dtape_map_shared_descriptor_t* copy_source = (copy && descriptor && !copy_on_write) ? descriptor : NULL;
	dtape_map_shared_descriptor_t* map_descriptor = copy_source ? NULL : descriptor;
	int map_prot = copy_source ? (PROT_READ | PROT_WRITE) : prot;
	dtape_memory_flags_t backing_flags = dtape_memory_flag_none;
	if (copy_on_write) {
		backing_flags = dtape_memory_flag_private;
	} else if (map_descriptor && !(max_protection & VM_PROT_WRITE)) {
		backing_flags = dtape_memory_flag_readonly_backing;
	}

	if (!(flags & VM_FLAGS_ANYWHERE)) {
		if (((*address & ~page_mask) & mask) != 0) {
			kr = KERN_NO_SPACE;
		} else {
			dtape_memory_flags_t memflags = dtape_memory_flag_fixed | backing_flags;
			if (flags & VM_FLAGS_OVERWRITE) {
				memflags |= dtape_memory_flag_overwrite;
			}
			mapped = dtape_task_map_pages(target_map, map_descriptor, page_count, map_prot, *address & ~page_mask, page_offset, memflags);
			if (!mapped) {
				kr = KERN_NO_SPACE;
			}
		}
	} else if ((mask | page_mask) == page_mask) {
		// *address is only a hint for where to start looking
		mapped = dtape_task_map_pages(target_map, map_descriptor, page_count, map_prot, *address & ~page_mask, page_offset, backing_flags);
		if (!mapped) {
			kr = KERN_NO_SPACE;
		}
	} else {
		// the address must be aligned to (mask + 1): reserve enough space to find an aligned
		// address in it, map there, and give back the rest of the reservation
		uint64_t alignment_mask = mask | page_mask;
		// page_mask is part of alignment_mask, so this equals (alignment_mask + 1) / page_size without overflowing
		uint64_t alignment_pages = alignment_mask / page_size + 1;
		uint64_t max_pages = (target_map->max_offset < SIZE_MAX ? target_map->max_offset : SIZE_MAX) / page_size;
		if (page_count > max_pages || alignment_pages - 1 > max_pages - page_count) {
			kr = KERN_NO_SPACE;
		} else {
			uint64_t reserved_pages = page_count + alignment_pages - 1;
			uintptr_t reserved = dtape_hooks->task_allocate_pages(target_map->dtape_task->context, reserved_pages, PROT_NONE, *address & ~page_mask, dtape_memory_flag_none);
			if (!reserved) {
				kr = KERN_NO_SPACE;
			} else {
				uintptr_t aligned = (reserved + alignment_mask) & ~(uintptr_t)alignment_mask;
				uintptr_t reserved_end = reserved + reserved_pages * page_size;
				uintptr_t mapped_end = aligned + page_count * page_size;

				mapped = dtape_task_map_pages(target_map, map_descriptor, page_count, map_prot, aligned, page_offset,
					dtape_memory_flag_fixed | dtape_memory_flag_overwrite | backing_flags);
				if (!mapped) {
					kr = KERN_NO_SPACE;
					dtape_hooks->task_free_pages(target_map->dtape_task->context, reserved, reserved_pages);
				} else {
					if (aligned > reserved) {
						dtape_hooks->task_free_pages(target_map->dtape_task->context, reserved, (aligned - reserved) / page_size);
					}
					if (reserved_end > mapped_end) {
						dtape_hooks->task_free_pages(target_map->dtape_task->context, mapped_end, (reserved_end - mapped_end) / page_size);
					}
				}
			}
		}
	}

	if (kr == KERN_SUCCESS && copy_source) {
		// the entry's bytes from its memfd; pages past its end stay zero (mapping them would fault)
		uint64_t start = page_offset * page_size;
		uint64_t length = page_count * page_size;
		uint64_t available = copy_source->size > start ? copy_source->size - start : 0;
		uint64_t copied = available < length ? available : length;
		if (copied > 0) {
			void* contents = mmap(NULL, copied, PROT_READ, MAP_PRIVATE, copy_source->memfd, start);
			if (contents == (void*)-1) {
				kr = KERN_RESOURCE_SHORTAGE;
			} else {
				if (!dtape_hooks->task_write_memory(target_map->dtape_task->context, mapped, contents, copied)) {
					kr = KERN_FAILURE;
				}
				munmap(contents, copied);
			}
		}
		if (kr == KERN_SUCCESS && map_prot != prot &&
		    dtape_hooks->task_change_protection(target_map->dtape_task->context, mapped, page_count, prot, false) != 0) {
			kr = KERN_FAILURE;
		}
		if (kr != KERN_SUCCESS) {
			dtape_hooks->task_free_pages(target_map->dtape_task->context, mapped, page_count);
		}
	}

	// the task's mapping keeps the memfd open; the server does not need it any longer
	if (descriptor) {
		dtape_map_shared_descriptor_release(descriptor);
	}

	if (kr != KERN_SUCCESS) {
		return kr;
	}

	*address = mapped;
	if (flags & VM_FLAGS_RETURN_DATA_ADDR) {
		*address += offset_in_page;
	}
	return KERN_SUCCESS;
};

kern_return_t mach_vm_msync(vm_map_t map, mach_vm_offset_t address, mach_vm_size_t size, vm_sync_t sync_flags) {
	if (map == VM_MAP_NULL) {
		// the port did not name a task whose memory the caller may look at
		return KERN_INVALID_ARGUMENT;
	}

	int linux_flags = 0;

	// TODO: give the Linux bits names/macros

	if (sync_flags & VM_SYNC_ASYNCHRONOUS) {
		linux_flags |= 1 << 0;
	}

	if (sync_flags & VM_SYNC_SYNCHRONOUS) {
		linux_flags |= 1 << 2;
	}

	if (sync_flags & VM_SYNC_INVALIDATE) {
		linux_flags |= 1 << 1;
	}

	if (!dtape_hooks->task_sync_memory(map->dtape_task->context, address, size, linux_flags)) {
		return KERN_FAILURE;
	}

	return KERN_SUCCESS;
};

kern_return_t mach_vm_page_info(vm_map_t map, mach_vm_address_t address, vm_page_info_flavor_t flavor, vm_page_info_t info, mach_msg_type_number_t* count) {
	if (map == VM_MAP_NULL) {
		// the port did not name a task whose memory the caller may look at
		return KERN_INVALID_ARGUMENT;
	}

	if (!count) {
		return KERN_INVALID_ARGUMENT;
	}

	// validate the request as XNU does, so unknown flavors keep their usual error
	switch (flavor) {
		case VM_PAGE_INFO_BASIC:
			// XNU also accepts one int less (the structure was once unpadded)
			if (*count != VM_PAGE_INFO_BASIC_COUNT && *count != VM_PAGE_INFO_BASIC_COUNT - 1) {
				return KERN_INVALID_ARGUMENT;
			}
			break;
		default:
			return KERN_INVALID_ARGUMENT;
	}

	// Page accounting is not implemented; let the caller handle unsupported queries.
	*count = 0;
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_vm_page_query(vm_map_t map, mach_vm_offset_t offset, int* disposition, int* ref_count) {
	return vm_map_page_query_internal(map, offset, disposition, ref_count);
};

kern_return_t mach_vm_page_range_query(vm_map_t map, mach_vm_offset_t address, mach_vm_size_t size, mach_vm_address_t dispositions_addr, mach_vm_size_t* dispositions_count) {
	// Page accounting is not implemented; let the caller handle unsupported queries.
	if (dispositions_count) *dispositions_count = 0;
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_vm_protect(vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, boolean_t set_maximum, vm_prot_t new_protection) {
	if (map == VM_MAP_NULL) {
		// the port did not name a task whose memory the caller may look at
		return KERN_INVALID_ARGUMENT;
	}

	// XNU's vm_map_protect with set_maximum only lowers (current &= new max) and never grants a
	// right; this set the current protection to the new maximum (vm_protect(t, a, n, TRUE, VM_PROT_ALL) made a guard
	// page RWX). There is no maximum on Linux and the current protection of another task isn't known here cheaply:
	// a maximum that is everything changes nothing, anything else is left as is (the in-process trap does it exactly).
	if (set_maximum) {
		return KERN_SUCCESS;
	}

	int prot = 0;

	// the task's pages are the host's (the map's page size), which on arm64 can be smaller than XNU's (PAGE_SIZE):
	// rounding to XNU's would change the protection of the task's neighbouring pages as well
	uintptr_t end_memaddr = vm_map_round_page(start + size, VM_MAP_PAGE_MASK(map));
	uintptr_t start_memaddr = vm_map_trunc_page(start, VM_MAP_PAGE_MASK(map));
	size_t protect_size = end_memaddr - start_memaddr;

	if (new_protection & VM_PROT_READ) {
		prot |= PROT_READ;
	}
	if (new_protection & VM_PROT_WRITE) {
		prot |= PROT_WRITE;
	}
	if (new_protection & VM_PROT_EXECUTE) {
		prot |= PROT_EXEC;
	}

	// Another task applies the protection itself: one of its threads does it for darlingserver, and goes on running
	// code meanwhile (its way back from that request), as its other threads may; on macOS, the kernel applies it. A
	// debugger that makes code writable to plant or remove a breakpoint, and executable again afterwards, would take
	// away the execute permission of code the task runs before the debugger is done, which it cannot survive. So
	// pages of another task that are executable now stay executable; the write permission is what the debugger needs.
	const bool keep_executable = map != current_map();

	int error = dtape_hooks->task_change_protection(map->dtape_task->context, start_memaddr, dtape_byte_count_to_page_count_round_up(protect_size), prot, keep_executable);
	if (error == 3 /* Linux ESRCH */) {
		// the task died (also while the call was under way): what a message to a dead task's port gets on macOS
		return MACH_SEND_INVALID_DEST;
	}
	if (error == 13 /* Linux EACCES */) {
		return KERN_PROTECTION_FAILURE;
	}
	if (error != 0) {
		return KERN_FAILURE;
	}

	return KERN_SUCCESS;
};

kern_return_t mach_vm_purgable_control(vm_map_t map, mach_vm_offset_t address, vm_purgable_t control, int* state) {
	// the MIG path (another task's map, or the trap's fallback) aborted darlingserver and with it
	// every process. Same answer as the in-process trap (libsystem_kernel mach_traps.c): nothing is ever purged here.
	if (!state && control != VM_PURGABLE_PURGE_ALL) {
		return KERN_INVALID_ARGUMENT;
	}
	switch (control) {
		case VM_PURGABLE_SET_STATE:
		case VM_PURGABLE_GET_STATE:
			*state = VM_PURGABLE_NONVOLATILE;
			return KERN_SUCCESS;
		case VM_PURGABLE_PURGE_ALL:
			return KERN_SUCCESS;
		default:
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t mach_vm_read_list(vm_map_t map, mach_vm_read_entry_t data_list, natural_t count) {
	// guest-reachable through MIG (also vm32 read_list). XNU's own body
	// (xnu://7195.141.2/osfmk/vm/vm_user.c) on our vm_map_copyin / vm_map_copyout.
	mach_msg_type_number_t i;
	kern_return_t error;
	vm_map_copy_t copy;

	if (map == VM_MAP_NULL || count > VM_MAP_ENTRY_MAX) {
		return KERN_INVALID_ARGUMENT;
	}

	error = KERN_SUCCESS;
	for (i = 0; i < count; i++) {
		vm_map_address_t map_addr = (vm_map_address_t)(data_list[i].address);
		vm_map_size_t map_size = (vm_map_size_t)(data_list[i].size);

		if (map_size != 0) {
			error = vm_map_copyin(map, map_addr, map_size, FALSE, &copy);
			if (KERN_SUCCESS == error) {
				error = vm_map_copyout(current_task()->map, &map_addr, copy);
				if (KERN_SUCCESS == error) {
					data_list[i].address = map_addr;
					continue;
				}
				vm_map_copy_discard(copy);
			}
		}
		data_list[i].address = (mach_vm_address_t)0;
		data_list[i].size = (mach_vm_size_t)0;
	}
	return error;
};

// the end of the task's user address space. Linux lists the x86_64 vsyscall page (at 0xffffffffff600000) among the
// mappings of a 64-bit process, but it lies in the kernel half of the address space and is not part of the task's memory.
// user space is the lower half of the address space for 64-bit processes (x86_64 and arm64) and the low 4 GiB for 32-bit ones.
static uint64_t region_lookup_end(vm_map_t map) {
	return (map->max_offset > VM_MAX_ADDRESS) ? (1ULL << 63) : (1ULL << 32);
};

// finds the region containing `address`, else the next one above it, as XNU's region lookups do.
// returns false if there is no region at or above `address` in the user address space.
static bool region_at_or_above(vm_map_t map, uint64_t address, dtape_memory_region_info_t* region_info) {
	const uint64_t end = region_lookup_end(map);

	if (address >= end) {
		return false;
	}

	if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, address, region_info)) {
		uintptr_t next = dtape_hooks->task_get_next_region(map->dtape_task->context, address);
		if (next == 0 || next >= end || !dtape_hooks->task_get_memory_region_info(map->dtape_task->context, next, region_info)) {
			return false;
		}
	}

	return region_info->start_address < end;
};

kern_return_t mach_vm_region(vm_map_t map, mach_vm_offset_t* address, mach_vm_size_t* size, vm_region_flavor_t flavor, vm_region_info_t info, mach_msg_type_number_t* count, mach_port_t* object_name) {
	if (map == VM_MAP_NULL) {
		// the port did not name a task whose memory the caller may look at
		return KERN_INVALID_ARGUMENT;
	}

	switch (flavor) {
		case VM_REGION_BASIC_INFO:
		case VM_REGION_BASIC_INFO_64: {
			kern_return_t kr = KERN_FAILURE;
			dtape_memory_region_info_t region_info;

			if (!region_at_or_above(map, *address, &region_info)) {
				kr = KERN_INVALID_ADDRESS;
				goto region_info_out;
			}

			*address = region_info.start_address;
			*size = region_info.page_count * sysconf(_SC_PAGESIZE);

			if (flavor == VM_REGION_BASIC_INFO_64) {
				vm_region_basic_info_64_t out = (vm_region_basic_info_64_t)info;

				if (*count < VM_REGION_BASIC_INFO_COUNT_64) {
					kr = KERN_INVALID_ARGUMENT;
					goto region_info_out;
				}
				*count = VM_REGION_BASIC_INFO_COUNT_64;

				out->protection = 0;

				if (region_info.protection & dtape_memory_protection_read)
					out->protection |= VM_PROT_READ;
				if (region_info.protection & dtape_memory_protection_write)
					out->protection |= VM_PROT_WRITE;
				// This is a special hack for LLDB. For processes started as suspended, with two RX segments.
				// However, in order to avoid failures, they are actually mapped as RWX and are to be changed to RX later by dyld.
				if (region_info.protection & dtape_memory_protection_execute)
					//out->protection |= VM_PROT_EXECUTE;
					out->protection = VM_PROT_EXECUTE | VM_PROT_READ;

				out->offset = region_info.map_offset;
				out->shared = region_info.shared;
				out->behavior = VM_BEHAVIOR_DEFAULT;
				out->user_wired_count = 0;
				out->inheritance = 0;
				out->max_protection = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
				out->reserved = FALSE;
			} else {
				vm_region_basic_info_t out = (vm_region_basic_info_t)info;

				if (*count < VM_REGION_BASIC_INFO_COUNT) {
					kr = KERN_INVALID_ARGUMENT;
					goto region_info_out;
				}
				*count = VM_REGION_BASIC_INFO_COUNT;

				out->protection = 0;

				if (region_info.protection & dtape_memory_protection_read)
					out->protection |= VM_PROT_READ;
				if (region_info.protection & dtape_memory_protection_write)
					out->protection |= VM_PROT_WRITE;
				// This is a special hack for LLDB. For processes started as suspended, with two RX segments.
				// However, in order to avoid failures, they are actually mapped as RWX and are to be changed to RX later by dyld.
				if (region_info.protection & dtape_memory_protection_execute)
					//out->protection |= VM_PROT_EXECUTE;
					out->protection = VM_PROT_EXECUTE | VM_PROT_READ;

				out->offset = region_info.map_offset;
				out->shared = region_info.shared;
				out->behavior = VM_BEHAVIOR_DEFAULT;
				out->user_wired_count = 0;
				out->inheritance = 0;
				out->max_protection = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
				out->reserved = FALSE;
			}

			kr = KERN_SUCCESS;

region_info_out:
			if (object_name)
				*object_name = IP_NULL;

			return kr;
		};
		case VM_REGION_TOP_INFO: {
			dtape_memory_region_info_t region_info;
			uint64_t private_pages = 0;
			uint64_t shared_pages = 0;
			vm_region_top_info_t out = (vm_region_top_info_t)info;

			if (object_name)
				*object_name = IP_NULL;

			if (*count < VM_REGION_TOP_INFO_COUNT) {
				return KERN_INVALID_ARGUMENT;
			}

			if (!region_at_or_above(map, *address, &region_info)) {
				return KERN_INVALID_ADDRESS;
			}

			if (!dtape_hooks->task_get_region_residency(map->dtape_task->context, region_info.start_address, &private_pages, &shared_pages)) {
				private_pages = 0;
				shared_pages = 0;
			}

			*address = region_info.start_address;
			*size = region_info.page_count * sysconf(_SC_PAGESIZE);
			*count = VM_REGION_TOP_INFO_COUNT;

			memset(out, 0, sizeof(*out));
			// an identifier of the memory object: the backing file or shared memory object, else the region itself
			out->obj_id = (unsigned int)((region_info.inode != 0) ? (region_info.device ^ region_info.inode) : (region_info.start_address >> 12));
			if (region_info.shared) {
				// shared memory (a mapped memory entry or file mapped shared): all its resident pages count as shared
				out->share_mode = SM_SHARED;
				out->ref_count = 2;
				out->shared_pages_resident = (unsigned int)(private_pages + shared_pages);
			} else if (region_info.inode != 0) {
				// a private file mapping: copy-on-write of the file's pages
				out->share_mode = SM_COW;
				out->ref_count = 2;
				out->private_pages_resident = (unsigned int)private_pages;
				out->shared_pages_resident = (unsigned int)shared_pages;
			} else if (private_pages + shared_pages == 0) {
				// anonymous memory that was never touched has no memory object yet
				out->share_mode = SM_EMPTY;
				out->obj_id = 0;
			} else {
				out->share_mode = SM_PRIVATE;
				out->ref_count = 1;
				out->private_pages_resident = (unsigned int)(private_pages + shared_pages);
			}
			return KERN_SUCCESS;
		};
		default:
			// the flavor is guest-controlled: reject it as XNU does, never abort the server
			dtape_log_debug("%s: unsupported flavor %d", __FUNCTION__, flavor);
			if (object_name)
				*object_name = IP_NULL;
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t mach_vm_region_recurse(vm_map_t map, mach_vm_address_t* address, mach_vm_size_t* size, uint32_t* depth, vm_region_recurse_info_t info, mach_msg_type_number_t* infoCnt) {
	if (map == VM_MAP_NULL) {
		// the port did not name a task whose memory the caller may look at
		return KERN_INVALID_ARGUMENT;
	}

	if (*infoCnt < VM_REGION_SUBMAP_SHORT_INFO_COUNT_64) {
		return KERN_INVALID_ARGUMENT;
	}

	dtape_memory_region_info_t region_info;

	if (depth != NULL) {
		*depth = 0;
	}

	if (!region_at_or_above(map, *address, &region_info)) {
		return KERN_INVALID_ADDRESS;
	}

	*address = region_info.start_address;
	*size = region_info.page_count * sysconf(_SC_PAGESIZE);

	// as mach_vm_region's top info; never SM_EMPTY, a swapped-out region has no resident pages either
	const bool private_file = !region_info.shared && region_info.inode != 0;
	const unsigned char share_mode = region_info.shared ? SM_SHARED : (private_file ? SM_COW : SM_PRIVATE);
	const unsigned int ref_count = (region_info.shared || private_file) ? 2 : 1;

	// as XNU: a count below the V0 full form asks for the short form, whose fields are at other offsets
	if (*infoCnt < VM_REGION_SUBMAP_INFO_V0_COUNT_64) {
		vm_region_submap_short_info_64_t out = (vm_region_submap_short_info_64_t)info;

		*infoCnt = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
		memset(out, 0, *infoCnt * sizeof(natural_t));

		out->protection = dtape_prot_from_region(region_info.protection);
		out->offset = region_info.map_offset;
		out->share_mode = share_mode;
		out->external_pager = private_file;
		out->ref_count = ref_count;
		out->max_protection = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
	} else {
		vm_region_submap_info_64_t out = (vm_region_submap_info_64_t)info;
		uint64_t private_pages = 0;
		uint64_t shared_pages = 0;

		if (*infoCnt >= VM_REGION_SUBMAP_INFO_V2_COUNT_64) {
			*infoCnt = VM_REGION_SUBMAP_INFO_V2_COUNT_64;
		} else if (*infoCnt >= VM_REGION_SUBMAP_INFO_V1_COUNT_64) {
			*infoCnt = VM_REGION_SUBMAP_INFO_V1_COUNT_64;
		} else {
			*infoCnt = VM_REGION_SUBMAP_INFO_V0_COUNT_64;
		}
		// the caller's buffer holds only this many words; what the host cannot tell stays zero
		memset(out, 0, *infoCnt * sizeof(natural_t));

		out->protection = dtape_prot_from_region(region_info.protection);
		out->offset = region_info.map_offset;
		out->share_mode = share_mode;
		out->external_pager = private_file;
		out->ref_count = ref_count;
		out->max_protection = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;

		if (dtape_hooks->task_get_region_residency(map->dtape_task->context, region_info.start_address, &private_pages, &shared_pages)) {
			out->pages_resident = (unsigned int)(private_pages + shared_pages);
			if (region_info.inode == 0) {
				// no file to read them back from: gcore drops the contents of a region with no dirty pages
				out->pages_dirtied = out->pages_resident;
			}
		}
	}

	return KERN_SUCCESS;
};

typedef struct dtape_remap_piece {
	struct dtape_remap_piece* next;
	dtape_memory_region_info_t region;
	dtape_map_shared_entry_t* source;
	dtape_map_shared_entry_t* target;
	uintptr_t address;
	size_t size;
} dtape_remap_piece_t;

static void dtape_remap_pieces_destroy(dtape_remap_piece_t* piece) {
	while (piece) {
		dtape_remap_piece_t* next = piece->next;
		if (piece->source)
			dtape_map_shared_entry_destroy(piece->source);
		if (piece->target)
			dtape_map_shared_entry_destroy(piece->target);
		free(piece);
		piece = next;
	}
};

// The contents of memory that is about to be replaced by a shared mapping. Pages without read access
// (PROT_NONE reservations, execute-only code) have contents too and can be remapped like any other, and
// other threads of the task may change the protection at any time, so the read does not depend on it.
static kern_return_t dtape_remap_read(vm_map_t map, uintptr_t address, void* buffer, size_t length) {
	if (map != kernel_map) {
		return dtape_hooks->task_read_protected_memory(map->dtape_task->context, address, buffer, length) ? KERN_SUCCESS : KERN_FAILURE;
	}
	return copyinmap(map, address, buffer, length);
};

static kern_return_t dtape_remap_prepare_piece(vm_map_t map, dtape_remap_piece_t* piece, size_t page_size) {
	uint64_t offset = 0;
	dtape_map_shared_descriptor_t* descriptor =
		dtape_descriptor_for_region(&piece->region, piece->address, piece->size, &offset);
	kern_return_t kr = KERN_SUCCESS;
	if (!descriptor) {
		// Copying an independently shared file to a new object would disconnect its aliases.
		if (piece->region.shared)
			return KERN_NOT_SUPPORTED;

		void* staging;
		descriptor = dtape_memory_entry_descriptor_create(piece->size, &staging);
		if (!descriptor)
			return KERN_RESOURCE_SHORTAGE;
		kr = dtape_remap_read(map, piece->address, staging, piece->size);
		munmap(staging, piece->size);
		if (kr == KERN_SUCCESS) {
			piece->source = dtape_map_shared_entry_create(piece->address, piece->size, 0, descriptor);
			if (!piece->source)
				kr = KERN_RESOURCE_SHORTAGE;
		}
	}

	if (kr == KERN_SUCCESS) {
		piece->target = dtape_map_shared_entry_create(0, piece->size, offset / page_size, descriptor);
		if (!piece->target)
			kr = KERN_RESOURCE_SHORTAGE;
	}
	dtape_map_shared_descriptor_release(descriptor);
	return kr;
};

// Whether a piece still has the protection and backing it was prepared for. Only the piece itself counts:
// the host mapping around it is split and merged whenever the task changes the protection of pages next to it.
static bool dtape_remap_piece_unchanged(vm_map_t map, const dtape_remap_piece_t* piece) {
	dtape_memory_region_info_t current;
	const dtape_memory_region_info_t* original = &piece->region;
	const size_t page_size = sysconf(_SC_PAGESIZE);
	return dtape_hooks->task_get_memory_region_info(map->dtape_task->context, piece->address, &current) &&
		current.start_address <= piece->address &&
		current.start_address + current.page_count * page_size >= piece->address + piece->size &&
		current.device == original->device && current.inode == original->inode &&
		(!current.inode || current.map_offset + (piece->address - current.start_address) ==
			original->map_offset + (piece->address - original->start_address)) &&
		current.shared == original->shared && current.protection == original->protection;
};

// Prepares an object for each host mapping of a range, the one it maps or a new one with its contents; the caller destroys the pieces, also after an error; Example (#bybylang): fn collect(map, at, end) { while at < end { r = map.region(at); pieces += prepare(r); rights &= r.rights; at = r.end } }
static kern_return_t dtape_remap_collect_pieces(vm_map_t src_map, uintptr_t start, uintptr_t end, dtape_remap_piece_t** pieces, vm_prot_t* common_protection) {
	const size_t page_size = sysconf(_SC_PAGESIZE);
	dtape_remap_piece_t** next_piece = pieces;
	*pieces = NULL;
	*common_protection = VM_PROT_ALL;

	// Collect all pieces before changing either map. Gaps and unsupported backing
	// objects fail here, before any part of the destination can be replaced.
	// Other threads of the task may change the protection of the range meanwhile
	// (committing more of a reservation); the pieces are then collected again.
	for (unsigned attempt = 1;; ++attempt) {
		bool changed = false;
		for (uintptr_t at = start; at < end;) {
			dtape_remap_piece_t* piece = calloc(1, sizeof(*piece));
			if (!piece) {
				return KERN_RESOURCE_SHORTAGE;
			}
			*next_piece = piece;
			next_piece = &piece->next;
			piece->address = at;
			if (!dtape_hooks->task_get_memory_region_info(src_map->dtape_task->context, at, &piece->region) ||
					piece->region.start_address > at) {
				return KERN_INVALID_ADDRESS;
			}
			uint64_t last = piece->region.start_address + piece->region.page_count * page_size;
			if (last <= at) {
				return KERN_INVALID_ADDRESS;
			}
			piece->size = (last < end ? last : end) - at;
			kern_return_t kr = dtape_remap_prepare_piece(src_map, piece, page_size);
			if (kr != KERN_SUCCESS)
				return kr;
			*common_protection &= dtape_prot_from_region(piece->region.protection);
			at += piece->size;
		}

		for (dtape_remap_piece_t* piece = *pieces; piece && !changed; piece = piece->next) {
			changed = !dtape_remap_piece_unchanged(src_map, piece);
		}
		if (!changed)
			break;
		if (attempt == 100) {
			return KERN_INVALID_ADDRESS;
		}
		dtape_remap_pieces_destroy(*pieces);
		*pieces = NULL;
		next_piece = pieces;
		*common_protection = VM_PROT_ALL;
	}
	return KERN_SUCCESS;
};

// Replaces the pages of the pieces that got a new object by a shared mapping of it, with the same protection; Example (#bybylang): fn share_sources(map, pieces) { for p in pieces where p.source { map.replace(p.at, p.source.object, p.rights) } }
static kern_return_t dtape_remap_share_sources(vm_map_t src_map, dtape_remap_piece_t* pieces) {
	const size_t page_size = sysconf(_SC_PAGESIZE);
	const dtape_memory_flags_t overwrite = dtape_memory_flag_fixed | dtape_memory_flag_overwrite;

	for (dtape_remap_piece_t* piece = pieces; piece; piece = piece->next) {
		if (!piece->source)
			continue;
		// As with the uniform remap, writes racing copyinmap and this replacement
		// cannot be made atomic across the host's address spaces.
		int prot = dtape_linux_protection(dtape_prot_from_region(piece->region.protection));
		uintptr_t mapped = dtape_task_map_pages(src_map, piece->source->descriptor,
			piece->size / page_size, prot, piece->address, 0, overwrite);
		if (mapped != piece->address) {
			return KERN_FAILURE;
		}
		dtape_map_insert_shared_entry(src_map, piece->source);
		piece->source = NULL;
	}
	return KERN_SUCCESS;
};

// Shares a range that several host mappings back: the result names the object of each, in the order of the range; Example (#bybylang): fn share_range(map, from, to) { found = collect(map, from, to); share_sources(map, found); found.map(p => Piece(p.object, p.offset, p.size)) }
static kern_return_t dtape_share_range_in_pieces(vm_map_t map, uintptr_t start, uintptr_t end, vm_prot_t* common_protection, dtape_memory_entry_pieces_t** out_pieces) {
	dtape_remap_piece_t* found = NULL;
	dtape_memory_entry_pieces_t* pieces = NULL;
	size_t count = 0;

	kern_return_t kr = dtape_remap_collect_pieces(map, start, end, &found, common_protection);
	if (kr != KERN_SUCCESS)
		goto out;
	for (dtape_remap_piece_t* piece = found; piece; piece = piece->next) {
		++count;
	}
	// a list with room for all of them; Example (#bybylang): pieces = list(count)
	pieces = malloc(sizeof(*pieces) + count * sizeof(pieces->pieces[0]));
	if (!pieces) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}
	kr = dtape_remap_share_sources(map, found);
	if (kr != KERN_SUCCESS) {
		free(pieces);
		goto out;
	}

	pieces->count = 0;
	for (dtape_remap_piece_t* piece = found; piece; piece = piece->next) {
		dtape_memory_entry_piece_t* out = &pieces->pieces[pieces->count++];
		out->descriptor = piece->target->descriptor;
		out->page_offset = piece->target->page_offset;
		out->size = piece->size;
		dtape_map_shared_descriptor_retain(out->descriptor);
	}
	*out_pieces = pieces;

out:
	dtape_remap_pieces_destroy(found);
	return kr;
};

// Keep one backing object and protection per source piece. A table grown by
// remapping its old part must continue aliasing the older table after another grow.
static kern_return_t mach_vm_remap_shared_pieces(vm_map_t target_map, mach_vm_offset_t* address,
		mach_vm_offset_t mask, int flags, vm_map_t src_map, uintptr_t start,
		uintptr_t end, uintptr_t data_offset, vm_prot_t* cur_protection,
		vm_prot_t* max_protection) {
	const size_t page_size = sysconf(_SC_PAGESIZE);
	const dtape_memory_flags_t overwrite = dtape_memory_flag_fixed | dtape_memory_flag_overwrite;
	dtape_remap_piece_t* pieces = NULL;
	vm_prot_t common_protection = VM_PROT_ALL;
	mach_vm_offset_t destination = *address;
	size_t size = end - start;
	kern_return_t kr = KERN_SUCCESS;

	kr = dtape_remap_collect_pieces(src_map, start, end, &pieces, &common_protection);
	if (kr != KERN_SUCCESS)
		goto out;
	kr = dtape_remap_share_sources(src_map, pieces);
	if (kr != KERN_SUCCESS)
		goto out;

	kr = mach_vm_map_external(target_map, &destination, size, mask,
		flags & (VM_FLAGS_ANYWHERE | VM_FLAGS_OVERWRITE), IP_NULL, 0, FALSE,
		VM_PROT_NONE, VM_PROT_ALL, VM_INHERIT_DEFAULT);
	if (kr != KERN_SUCCESS)
		goto out;

	for (dtape_remap_piece_t* piece = pieces; piece; piece = piece->next) {
		uintptr_t target_address = destination + (piece->address - start);
		int prot = dtape_linux_protection(dtape_prot_from_region(piece->region.protection));
		uintptr_t mapped = dtape_task_map_pages(target_map, piece->target->descriptor,
			piece->size / page_size, prot, target_address, piece->target->page_offset, overwrite);
		if (mapped != target_address) {
			dtape_hooks->task_free_pages(target_map->dtape_task->context, destination, size / page_size);
			kr = KERN_FAILURE;
			goto out;
		}
		piece->target->address = target_address;
	}

	for (dtape_remap_piece_t* piece = pieces; piece; piece = piece->next) {
		dtape_map_insert_shared_entry(target_map, piece->target);
		piece->target = NULL;
	}
	*address = destination + ((flags & VM_FLAGS_RETURN_DATA_ADDR) ? data_offset : 0);
	*cur_protection = common_protection;
	*max_protection = VM_PROT_ALL;

out:
	dtape_remap_pieces_destroy(pieces);
	return kr;
};

static kern_return_t mach_vm_remap_external_shared(vm_map_t target_map, mach_vm_offset_t* address, mach_vm_size_t size, mach_vm_offset_t mask, int flags, vm_map_t src_map, mach_vm_offset_t memory_address, vm_prot_t* cur_protection, vm_prot_t* max_protection, vm_inherit_t inheritance) {
	kern_return_t kr = KERN_SUCCESS;
	int memfd = -1;
	void* mapped_addr = NULL;
	dtape_memory_region_info_t region_info;
	int prot = 0;
	vm_map_address_t target_addr = 0;
	vm_prot_t vm_prot = VM_PROT_NONE;
	dtape_map_shared_descriptor_t* descriptor = NULL;
	dtape_map_shared_entry_t* src_shared_entry = NULL;
	dtape_map_shared_entry_t* target_shared_entry = NULL;
	uint64_t byte_offset = 0;
	dtape_map_shared_entry_t* src_existing_entries[8];
	size_t src_existing_entry_count = 0;

	// the task's pages are the host's (the map's page size), which on arm64 can be smaller than XNU's (PAGE_SIZE):
	// rounding to XNU's would share, and replace, the task's neighbouring pages as well
	if (size == 0 || memory_address > UINTPTR_MAX - VM_MAP_PAGE_MASK(src_map) ||
			size > UINTPTR_MAX - VM_MAP_PAGE_MASK(src_map) - memory_address)
		return KERN_INVALID_ARGUMENT;
	uintptr_t end_memaddr = vm_map_round_page(memory_address + size, VM_MAP_PAGE_MASK(src_map));
	uintptr_t start_memaddr = vm_map_trunc_page(memory_address, VM_MAP_PAGE_MASK(src_map));
	size_t map_size = end_memaddr - start_memaddr;

	if (!dtape_hooks->task_get_memory_region_info(src_map->dtape_task->context, start_memaddr, &region_info) ||
			region_info.start_address > start_memaddr)
		return KERN_INVALID_ADDRESS;
	bool needs_aligned_reservation = (flags & VM_FLAGS_ANYWHERE) && (mask & ~VM_MAP_PAGE_MASK(target_map));
	if (needs_aligned_reservation ||
			region_info.start_address + region_info.page_count * sysconf(_SC_PAGESIZE) < end_memaddr) {
		return mach_vm_remap_shared_pieces(target_map, address, mask, flags, src_map,
			start_memaddr, end_memaddr, memory_address - start_memaddr, cur_protection, max_protection);
	}

	if (region_info.protection & dtape_memory_protection_read) {
		prot |= PROT_READ;
		vm_prot |= VM_PROT_READ;
	}
	if (region_info.protection & dtape_memory_protection_write) {
		prot |= PROT_WRITE;
		vm_prot |= VM_PROT_WRITE;
	}
	if (region_info.protection & dtape_memory_protection_execute) {
		prot |= PROT_EXEC;
		vm_prot |= VM_PROT_EXECUTE;
	}

	descriptor = dtape_descriptor_for_region(&region_info, start_memaddr, map_size, &byte_offset);
	if (descriptor)
		goto src_setup_done;

	dtape_map_sweep_shared_entries(src_map, start_memaddr, map_size);
	dtape_mutex_lock(&src_map->shared_entry_lock);

	src_existing_entry_count = dtape_map_find_shared_entries_locked(src_map, start_memaddr, map_size, src_existing_entries, sizeof(src_existing_entries) / sizeof(*src_existing_entries));

	if (src_existing_entry_count == 1 && src_existing_entries[0]->address == start_memaddr && src_existing_entries[0]->size >= map_size) {
		// special case for what LLDB does with dyld info
		dtape_map_shared_descriptor_retain(src_existing_entries[0]->descriptor);
		descriptor = src_existing_entries[0]->descriptor;
		byte_offset = src_existing_entries[0]->page_offset * sysconf(_SC_PAGESIZE);
		dtape_mutex_unlock(&src_map->shared_entry_lock);
		goto src_setup_done;
	} else if (src_existing_entry_count != 0) {
		// TODO: handle this case gracefully
		dtape_mutex_unlock(&src_map->shared_entry_lock);
		dtape_stub_safe("Cannot complexly remap existing shared regions yet");
		kr = KERN_NOT_SUPPORTED;
		goto out;
	}

	dtape_mutex_unlock(&src_map->shared_entry_lock);

	memfd = memfd_create("darling-remapped", MFD_CLOEXEC);
	if (memfd < 0) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}

	if (ftruncate(memfd, map_size) < 0) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}

	mapped_addr = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, memfd, 0);
	if (mapped_addr == MAP_FAILED) {
		mapped_addr = NULL;
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}

	descriptor = dtape_map_shared_descriptor_create(memfd, map_size);
	if (!descriptor) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}
	memfd = -1; // the descriptor now owns the memfd

	// FIXME: there's a race here between us reading the memory from the source process into the memfd and
	//        when we actually replace the mapping in the source process with our shared version.
	//        in that short window, other threads in the source process may be modifying the region
	//        and any changes they make during that time will be lost when we replace it with our shared version.
	//
	//        even if we refactor this code to perform the memfd creation and setup within the source process,
	//        there would still be a race since we can't actually prevent other threads from accessing that memory.

	kr = dtape_remap_read(src_map, start_memaddr, mapped_addr, map_size);
	if (kr != KERN_SUCCESS) {
		goto out;
	}

	// Reading a large range takes a while, and the task may have changed its protection meanwhile (committing
	// part of a reservation). Replace the pages with the protection they have now; if it is no longer the same
	// for the whole range, remap it piece by piece. A change after this point is still not noticed.
	dtape_memory_region_info_t now;
	if (!dtape_hooks->task_get_memory_region_info(src_map->dtape_task->context, start_memaddr, &now) ||
			now.start_address > start_memaddr ||
			now.start_address + now.page_count * sysconf(_SC_PAGESIZE) < end_memaddr) {
		kr = mach_vm_remap_shared_pieces(target_map, address, mask, flags, src_map,
			start_memaddr, end_memaddr, memory_address - start_memaddr, cur_protection, max_protection);
		goto out;
	}
	if (now.protection != region_info.protection) {
		prot = dtape_linux_protection(dtape_prot_from_region(now.protection));
		vm_prot = dtape_prot_from_region(now.protection);
	}

	if (dtape_hooks->task_map_file(src_map->dtape_task->context, descriptor->memfd, dtape_byte_count_to_page_count_round_up(map_size), prot, start_memaddr, 0, dtape_memory_flag_fixed | dtape_memory_flag_overwrite) != start_memaddr) {
		kr = KERN_FAILURE;
		goto out;
	}

	src_shared_entry = dtape_map_shared_entry_create(start_memaddr, map_size, 0, descriptor);
	if (!src_shared_entry) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}

	dtape_map_insert_shared_entry(src_map, src_shared_entry);
	src_shared_entry = NULL; // the map now owns the shared entry

src_setup_done:
	{
		dtape_memory_flags_t target_flags = dtape_memory_flag_none;
		vm_map_address_t req_addr = 0;
		if (!(flags & VM_FLAGS_ANYWHERE)) {
			target_flags |= dtape_memory_flag_fixed;
			req_addr = vm_map_trunc_page(*address, VM_MAP_PAGE_MASK(target_map));
			if (flags & VM_FLAGS_OVERWRITE) {
				target_flags |= dtape_memory_flag_overwrite;
			}
		}
		target_addr = dtape_task_map_pages(target_map, descriptor,
			dtape_byte_count_to_page_count_round_up(map_size), prot, req_addr,
			byte_offset / sysconf(_SC_PAGESIZE), target_flags);
	}
	if (!target_addr) {
		// a fixed address that cannot be mapped (the range is in use and VM_FLAGS_OVERWRITE is not set) is KERN_NO_SPACE
		kr = (flags & VM_FLAGS_ANYWHERE) ? KERN_FAILURE : KERN_NO_SPACE;
		goto out;
	}

	target_shared_entry = dtape_map_shared_entry_create(target_addr, map_size,
		byte_offset / sysconf(_SC_PAGESIZE), descriptor);
	if (!target_shared_entry) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}

	dtape_map_insert_shared_entry(target_map, target_shared_entry);
	target_shared_entry = NULL; // the map now owns the shared entry

	*max_protection = VM_PROT_ALL;
	*cur_protection = vm_prot;
	*address = target_addr;

	if (flags & VM_FLAGS_RETURN_DATA_ADDR) {
		*address += memory_address - start_memaddr;
	}

out:
	if (mapped_addr) {
		if (munmap(mapped_addr, map_size) < 0) {
			dtape_log_error("failed to unmap memfd");
		}
	}

	if (descriptor) {
		dtape_map_shared_descriptor_release(descriptor);
	}

	if (src_shared_entry) {
		dtape_map_shared_entry_destroy(src_shared_entry);
	}

	if (target_shared_entry) {
		dtape_map_shared_entry_destroy(target_shared_entry);
	}

	if (memfd >= 0) {
		close(memfd);
	}

	return kr;
};

kern_return_t mach_vm_remap_external(vm_map_t target_map, mach_vm_offset_t* address, mach_vm_size_t size, mach_vm_offset_t mask, int flags, vm_map_t src_map, mach_vm_offset_t memory_address, boolean_t copy, vm_prot_t* cur_protection, vm_prot_t* max_protection, vm_inherit_t inheritance) {
	kern_return_t kr = KERN_SUCCESS;
	vm_map_copy_t mem_copy = NULL;
	vm_map_address_t addr = 0;
	bool dealloc = false;

	// a port that is not a task port converts to a null map
	if (target_map == VM_MAP_NULL || src_map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	if (!copy) {
		return mach_vm_remap_external_shared(target_map, address, size, mask, flags, src_map, memory_address, cur_protection, max_protection, inheritance);
	}

	kr = vm_map_copyin(src_map, memory_address, size, FALSE, &mem_copy);
	if (kr != KERN_SUCCESS) {
		goto out;
	}

	dtape_memory_flags_t memflags = 0;
	if (!(flags & VM_FLAGS_ANYWHERE)) {
		memflags |= dtape_memory_flag_fixed;
	}
	if (flags & VM_FLAGS_OVERWRITE) {
		memflags |= dtape_memory_flag_overwrite;
	}

	// read the source region's protection BEFORE allocating the
	// destination. A fixed-overwrite copy can remap a page onto itself, so the
	// allocation below would replace the source's protection with rwx and a
	// later query would read rwx. The source must be one region spanning the
	// whole copied range; otherwise the copy keeps the old rwx/report-rw
	// behaviour. See the protection step after the copy.
	const uintptr_t src_page = (uintptr_t) sysconf(_SC_PAGESIZE);
	dtape_memory_region_info_t src_region;
	vm_prot_t src_prot = VM_PROT_NONE;
	bool src_uniform = size != 0 &&
	    dtape_hooks->task_get_memory_region_info(src_map->dtape_task->context, (uintptr_t) memory_address, &src_region) &&
	    src_region.start_address <= (uintptr_t) memory_address &&
	    src_region.start_address + src_region.page_count * src_page >= (uintptr_t) memory_address + size;
	if (src_uniform)
		src_prot = dtape_prot_from_region(src_region.protection);

	int prot = PROT_READ | PROT_WRITE;

	// TODO: properly determine when to make memory executable by looking at the protection of the source region;
	//       for now, we just always make it executable for compatibility with libobjc's trampolines
	prot |= PROT_EXEC;

	addr = dtape_hooks->task_allocate_pages(target_map->dtape_task->context, dtape_byte_count_to_page_count_round_up(size), prot, (flags & VM_FLAGS_ANYWHERE) ? 0 : *address, memflags);
	if (!addr) {
		kr = KERN_RESOURCE_SHORTAGE;
		goto out;
	}

	dealloc = true;

	kr = vm_map_copy_overwrite(target_map, addr, mem_copy, mem_copy->size, TRUE);
	if (kr != KERN_SUCCESS) {
		goto out;
	}

	dealloc = false;

	// a successful copy-out consumes the copy
	mem_copy = NULL;

	// XNU's copy keeps the source's current protection and
	// reports it as cur_protection, with the full maximum (measured on macOS
	// 15: a copy of r-x __TEXT comes back cur r-x, max rwx). The destination
	// was allocated rwx so the data could be written; tighten it to the
	// source's protection, captured above before the allocation. Only the
	// single uniform-region source is handled (libobjc's block trampolines
	// copy an r-x template and only execute it; mach_vm_read-style copies take
	// one segment). The protection is applied to exactly the destination
	// allocation [addr, addr + round_up(size)), never beyond it. Anything else
	// (a split source, an unreadable region, a failed change) keeps the old
	// behaviour: left rwx, reported rw.
	{
		const size_t dest_pages = dtape_byte_count_to_page_count_round_up(size);
		bool uniform = src_uniform;
		if (uniform) {
			int linux_prot = ((src_prot & VM_PROT_READ) ? PROT_READ : 0) |
			    ((src_prot & VM_PROT_WRITE) ? PROT_WRITE : 0) |
			    ((src_prot & VM_PROT_EXECUTE) ? PROT_EXEC : 0);
			if (linux_prot != (PROT_READ | PROT_WRITE | PROT_EXEC) &&
			    dtape_hooks->task_change_protection(target_map->dtape_task->context, addr, dest_pages, linux_prot, false) != 0)
				uniform = false; /* could not tighten: fall back, leave it rwx */
		}
		*max_protection = VM_PROT_ALL;
		*cur_protection = uniform ? src_prot : (VM_PROT_READ | VM_PROT_WRITE);
	}
	*address = addr;

out:
	if (mem_copy) {
		vm_map_copy_discard(mem_copy);
	}
	if (dealloc) {
		dtape_hooks->task_free_pages(target_map->dtape_task->context, addr, dtape_byte_count_to_page_count_round_up(size));
	}
	return kr;
};

// Code copied from xnu/osfmk/vm/vm_user.c
kern_return_t mach_vm_remap_new_external(vm_map_t target_map, mach_vm_offset_t* address, mach_vm_size_t size, mach_vm_offset_t mask, int flags, mach_port_t src_tport, mach_vm_offset_t memory_address, boolean_t copy, vm_prot_t* cur_protection, vm_prot_t* max_protection, vm_inherit_t inheritance) {
	vm_tag_t tag;
	vm_map_offset_t         map_addr;
	kern_return_t           kr;
	vm_map_t src_map;

	flags |= VM_FLAGS_RETURN_DATA_ADDR;
	VM_GET_FLAGS_ALIAS(flags, tag);

	/* filter out any kernel-only flags */
	if (flags & ~VM_FLAGS_USER_REMAP) {
		return KERN_INVALID_ARGUMENT;
	}

	if (target_map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	if ((*cur_protection & ~VM_PROT_ALL) ||
	    (*max_protection & ~VM_PROT_ALL) ||
	    (*cur_protection & *max_protection) != *cur_protection) {
		return KERN_INVALID_ARGUMENT;
	}
	if ((*max_protection & (VM_PROT_WRITE | VM_PROT_EXECUTE)) ==
	    (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
		/*
		 * XXX FBDP TODO
		 * enforce target's "wx" policies
		 */
		return KERN_PROTECTION_FAILURE;
	}

	if (copy || *max_protection == VM_PROT_READ || *max_protection == VM_PROT_NONE) {
		src_map = convert_port_to_map_read(src_tport);
	} else {
		src_map = convert_port_to_map(src_tport);
	}

	if (src_map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	map_addr = (vm_map_offset_t)*address;

	// I wasn't able to find an reimplementation of vm_map_remap in darlingserver,
	// so we will use mach_vm_remap_external for the time being.
	kr = mach_vm_remap_external(target_map,
	    &map_addr,
	    size,
	    mask,
	    flags,
	    src_map,
	    memory_address,
	    copy,
	    cur_protection,    /* IN/OUT */
	    max_protection,    /* IN/OUT */
	    inheritance);

	*address = map_addr;
	vm_map_deallocate(src_map);

	if (kr == KERN_SUCCESS) {
		ipc_port_release_send(src_tport);  /* consume on success */
	}
	return kr;
};

kern_return_t mach_vm_wire_external(host_priv_t host_priv, vm_map_t map, mach_vm_offset_t start, mach_vm_size_t size, vm_prot_t access) {
	// guest-reachable through MIG.
	// Nothing is paged out of a guest's processes in a way they could notice, so wiring is accepted (as
	// vm_map_wire_kernel and vm32__task_wire here) after XNU's checks.
	if (host_priv == HOST_PRIV_NULL) {
		return KERN_INVALID_HOST;
	}
	if (map == VM_MAP_NULL || (access & ~VM_PROT_ALL) != 0 || start + size < start) {
		return KERN_INVALID_ARGUMENT;
	}
	return KERN_SUCCESS;
};

kern_return_t mach_zone_force_gc(host_t host) {
	// guest-reachable through MIG.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_SUCCESS;
};

kern_return_t mach_zone_get_btlog_records(host_priv_t host, mach_zone_name_t name, zone_btrecord_array_t* recsp, mach_msg_type_number_t* recsCntp) {
	dtape_stub_safe();
	return KERN_FAILURE;
};

kern_return_t mach_zone_get_zlog_zones(host_priv_t host, mach_zone_name_array_t* namesp, mach_msg_type_number_t* namesCntp) {
	dtape_stub_safe();
	return KERN_FAILURE;
};

kern_return_t mach_zone_info(host_priv_t host, mach_zone_name_array_t* namesp, mach_msg_type_number_t* namesCntp, mach_zone_info_array_t* infop, mach_msg_type_number_t* infoCntp) {
	// guest-reachable through MIG.
	// No zone allocator to describe.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_FAILURE;
};

kern_return_t mach_zone_info_for_largest_zone(host_priv_t host, mach_zone_name_t* namep, mach_zone_info_t* infop) {
	// guest-reachable through MIG.
	// No zone allocator to describe.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_FAILURE;
};

kern_return_t mach_zone_info_for_zone(host_priv_t host, mach_zone_name_t name, mach_zone_info_t* infop) {
	// guest-reachable through MIG.
	// No zone allocator to describe.
	if (host == HOST_NULL) {
		return KERN_INVALID_HOST;
	}
	return KERN_FAILURE;
};

kern_return_t vm_map_page_query_internal(vm_map_t target_map, vm_map_offset_t offset, int* disposition, int* ref_count) {
	// Page accounting is not implemented; let the caller handle unsupported queries.
	if (disposition) *disposition = 0;
	if (ref_count) *ref_count = 0;
	return KERN_NOT_SUPPORTED;
};

kern_return_t vm_map_purgable_control(vm_map_t map, vm_map_offset_t address, vm_purgable_t control, int* state) {
	// reached from vm32 purgable_control (MIG). Same answer as mach_vm_purgable_control().
	return mach_vm_purgable_control(map, address, control, state);
};

kern_return_t vm_map_region(vm_map_t map, vm_map_offset_t* address, vm_map_size_t* size, vm_region_flavor_t flavor, vm_region_info_t info, mach_msg_type_number_t* count, mach_port_t* object_name) {
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t vm_map_region_recurse_64(vm_map_t map, vm_map_offset_t* address, vm_map_size_t* size, natural_t* nesting_depth, vm_region_submap_info_64_t submap_info, mach_msg_type_number_t* count) {
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t vm_map_unwire(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end, boolean_t user_wire) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t vm_map_wire_kernel(vm_map_t map, vm_map_offset_t start, vm_map_offset_t end, vm_prot_t caller_prot, vm_tag_t tag, boolean_t user_wire) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t vm32__task_wire(vm_map_t map, boolean_t must_wire) {
	dtape_stub_safe();
	return KERN_SUCCESS;
};

kern_return_t vm32__map_exec_lockdown(vm_map_t map) {
	// guest-reachable through MIG.
	// Nothing to lock down: accepted, as XNU does for a valid map.
	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}
	return KERN_SUCCESS;
};

// <copied from="xnu://7195.141.2/osfmk/vm/vm_user.c">

/*
 *	mach_vm_allocate allocates "zero fill" memory in the specfied
 *	map.
 */
kern_return_t
mach_vm_allocate_external(
	vm_map_t                map,
	mach_vm_offset_t        *addr,
	mach_vm_size_t  size,
	int                     flags)
{
	vm_tag_t tag;

	VM_GET_FLAGS_ALIAS(flags, tag);
	return mach_vm_allocate_kernel(map, addr, size, flags, tag);
}

/*
 *	vm_wire -
 *	Specify that the range of the virtual address space
 *	of the target task must not cause page faults for
 *	the indicated accesses.
 *
 *	[ To unwire the pages, specify VM_PROT_NONE. ]
 */
kern_return_t
vm_wire(
	host_priv_t             host_priv,
	vm_map_t                map,
	vm_offset_t             start,
	vm_size_t               size,
	vm_prot_t               access)
{
	kern_return_t           rc;

	if (host_priv == HOST_PRIV_NULL) {
		return KERN_INVALID_HOST;
	}

	if (map == VM_MAP_NULL) {
		return KERN_INVALID_TASK;
	}

	if ((access & ~VM_PROT_ALL) || (start + size < start)) {
		return KERN_INVALID_ARGUMENT;
	}

	if (size == 0) {
		rc = KERN_SUCCESS;
	} else if (access != VM_PROT_NONE) {
		rc = vm_map_wire_kernel(map,
		    vm_map_trunc_page(start,
		    VM_MAP_PAGE_MASK(map)),
		    vm_map_round_page(start + size,
		    VM_MAP_PAGE_MASK(map)),
		    access, VM_KERN_MEMORY_OSFMK,
		    TRUE);
	} else {
		rc = vm_map_unwire(map,
		    vm_map_trunc_page(start,
		    VM_MAP_PAGE_MASK(map)),
		    vm_map_round_page(start + size,
		    VM_MAP_PAGE_MASK(map)),
		    TRUE);
	}
	return rc;
}

/*
 *	mach_vm_deallocate -
 *	deallocates the specified range of addresses in the
 *	specified address map.
 */
kern_return_t
mach_vm_deallocate(
	vm_map_t                map,
	mach_vm_offset_t        start,
	mach_vm_size_t  size)
{
	if ((map == VM_MAP_NULL) || (start + size < start)) {
		return KERN_INVALID_ARGUMENT;
	}

	if (size == (mach_vm_offset_t) 0) {
		return KERN_SUCCESS;
	}

	return vm_map_remove(map,
	           vm_map_trunc_page(start,
	           VM_MAP_PAGE_MASK(map)),
	           vm_map_round_page(start + size,
	           VM_MAP_PAGE_MASK(map)),
	           VM_MAP_REMOVE_NO_FLAGS);
}

/*
 * Copies a range whose contents are a snapshot (see dtape_copied_range_snapshot()) by mapping the snapshot copy-on-write
 * over the destination too, so that the copy shares its pages as it does on macOS. Returns false, with nothing
 * done, if the range is something else or the destination can't be replaced.
 *
 * The new mapping has the destination's protection. Inheritance needs no care, as only VM_INHERIT_COPY is supported
 * (see mach_vm_inherit()), and a lower maximum protection is kept in the task by address. Locked memory has to stay locked,
 * so nothing is replaced in a task that has any.
 */
static bool dtape_copy_snapshot_range(vm_map_t map, uint64_t source, uint64_t size, uint64_t destination) {
	const uint64_t page_size = sysconf(_SC_PAGESIZE);
	dtape_memory_region_info_t from;
	dtape_memory_region_info_t to;
	bool copied = false;

	if (size < DTAPE_COPY_SNAPSHOT_MIN || ((source | size | destination) & (page_size - 1)) != 0 ||
	    source + size < source || destination + size < destination ||
	    dtape_hooks->task_has_locked_memory(map->dtape_task->context)) {
		return false;
	}
	// inside of one mapping each; the destination has to be memory that only this task sees, and writable
	if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, source, &from) ||
	    from.shared || from.inode == 0 || from.start_address > source ||
	    from.start_address + from.page_count * page_size < source + size) {
		return false;
	}
	if (!dtape_hooks->task_get_memory_region_info(map->dtape_task->context, destination, &to) ||
	    to.shared || !(to.protection & dtape_memory_protection_write) || to.start_address > destination ||
	    to.start_address + to.page_count * page_size < destination + size) {
		return false;
	}

	uint64_t offset = from.map_offset + (source - from.start_address);
	dtape_map_shared_descriptor_t* snapshot = dtape_map_shared_descriptor_find(from.device, from.inode);
	if (!snapshot) {
		return false;
	}
	// the task may have written to its mapping
	if (snapshot->sealed && offset <= snapshot->size && size <= snapshot->size - offset &&
	    dtape_snapshot_is_current(map, source, size, snapshot, offset)) {
		copied = dtape_task_map_pages(map, snapshot, size / page_size, dtape_linux_protection(dtape_prot_from_region(to.protection)),
			destination, offset / page_size, dtape_memory_flag_fixed | dtape_memory_flag_overwrite | dtape_memory_flag_private) == destination;
	}
	dtape_map_shared_descriptor_release(snapshot);
	return copied;
};

/*
 * mach_vm_copy -
 * Overwrite one range of the specified map with the contents of
 * another range within that same map (i.e. both address ranges
 * are "over there").
 */
kern_return_t
mach_vm_copy(
	vm_map_t                map,
	mach_vm_address_t       source_address,
	mach_vm_size_t  size,
	mach_vm_address_t       dest_address)
{
	vm_map_copy_t copy;
	kern_return_t kr;

	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	if (dtape_copy_snapshot_range(map, source_address, size, dest_address)) {
		dtape_note_range_origin(map, source_address, size, dest_address);
		return KERN_SUCCESS;
	}

	kr = vm_map_copyin(map, (vm_map_address_t)source_address,
	    (vm_map_size_t)size, FALSE, &copy);

	if (KERN_SUCCESS == kr) {
		if (copy) {
			assertf(copy->size == (vm_map_size_t) size, "Req size: 0x%llx, Copy size: 0x%llx\n", (uint64_t) size, (uint64_t) copy->size);
		}

		kr = vm_map_copy_overwrite(map,
		    (vm_map_address_t)dest_address,
		    copy, (vm_map_size_t) size, FALSE /* interruptible XXX */);

		if (KERN_SUCCESS != kr) {
			vm_map_copy_discard(copy);
		} else {
			dtape_note_range_origin(map, source_address, size, dest_address);
		}
	}
	return kr;
}

/*
 * mach_vm_read -
 * Read/copy a range from one address space and return it to the caller.
 *
 * It is assumed that the address for the returned memory is selected by
 * the IPC implementation as part of receiving the reply to this call.
 * If IPC isn't used, the caller must deal with the vm_map_copy_t object
 * that gets returned.
 *
 * JMM - because of mach_msg_type_number_t, this call is limited to a
 * single 4GB region at this time.
 *
 */
kern_return_t
mach_vm_read(
	vm_map_t                map,
	mach_vm_address_t       addr,
	mach_vm_size_t  size,
	pointer_t               *data,
	mach_msg_type_number_t  *data_size)
{
	kern_return_t   error;
	vm_map_copy_t   ipc_address;

	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	if ((mach_msg_type_number_t) size != size) {
		return KERN_INVALID_ARGUMENT;
	}

	error = vm_map_copyin(map,
	    (vm_map_address_t)addr,
	    (vm_map_size_t)size,
	    FALSE,              /* src_destroy */
	    &ipc_address);

	if (KERN_SUCCESS == error) {
		*data = (pointer_t) ipc_address;
		*data_size = (mach_msg_type_number_t) size;
		assert(*data_size == size);
	}
	return error;
}

/*
 * mach_vm_read_overwrite -
 * Overwrite a range of the current map with data from the specified
 * map/address range.
 *
 * In making an assumption that the current thread is local, it is
 * no longer cluster-safe without a fully supportive local proxy
 * thread/task (but we don't support cluster's anymore so this is moot).
 */

kern_return_t
mach_vm_read_overwrite(
	vm_map_t                map,
	mach_vm_address_t       address,
	mach_vm_size_t  size,
	mach_vm_address_t       data,
	mach_vm_size_t  *data_size)
{
	kern_return_t   error;
	vm_map_copy_t   copy;

	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	error = vm_map_copyin(map, (vm_map_address_t)address,
	    (vm_map_size_t)size, FALSE, &copy);

	if (KERN_SUCCESS == error) {
		if (copy) {
			assertf(copy->size == (vm_map_size_t) size, "Req size: 0x%llx, Copy size: 0x%llx\n", (uint64_t) size, (uint64_t) copy->size);
		}

		error = vm_map_copy_overwrite(current_thread()->map,
		    (vm_map_address_t)data,
		    copy, (vm_map_size_t) size, FALSE);
		if (KERN_SUCCESS == error) {
			*data_size = size;
			return error;
		}
		vm_map_copy_discard(copy);
	}
	return error;
}

/*
 * mach_vm_write -
 * Overwrite the specified address range with the data provided
 * (from the current map).
 */
kern_return_t
mach_vm_write(
	vm_map_t                        map,
	mach_vm_address_t               address,
	pointer_t                       data,
	mach_msg_type_number_t          size)
{
	if (map == VM_MAP_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	return vm_map_copy_overwrite(map, (vm_map_address_t)address,
	           (vm_map_copy_t) data, size, FALSE /* interruptible XXX */);
}

/*
 * mach_destroy_memory_entry:
 *
 * Drops a reference on a memory entry and destroys the memory entry if
 * there are no more references on it.
 * NOTE: This routine should not be called to destroy a memory entry from the
 * kernel, as it will not release the Mach port associated with the memory
 * entry.  The proper way to destroy a memory entry in the kernel is to
 * call mach_memort_entry_port_release() to release the kernel's send-right on
 * the memory entry's port.  When the last send right is released, the memory
 * entry will be destroyed via ipc_kobject_destroy().
 */
void
mach_destroy_memory_entry(
	ipc_port_t      port)
{
	vm_named_entry_t        named_entry;
#if MACH_ASSERT
	assert(ip_kotype(port) == IKOT_NAMED_ENTRY);
#endif /* MACH_ASSERT */
	named_entry = (vm_named_entry_t) ip_get_kobject(port);

	named_entry_lock(named_entry);
	named_entry->ref_count -= 1;

	if (named_entry->ref_count == 0) {
		if (named_entry->dtape_descriptor) {
			dtape_map_shared_descriptor_release(named_entry->dtape_descriptor);
			named_entry->dtape_descriptor = NULL;
		}
		if (named_entry->dtape_pieces) {
			dtape_memory_entry_pieces_destroy(named_entry->dtape_pieces);
			named_entry->dtape_pieces = NULL;
		}
		if (named_entry->is_sub_map) {
			vm_map_deallocate(named_entry->backing.map);
		} else if (named_entry->is_copy) {
			vm_map_copy_discard(named_entry->backing.copy);
		} else if (named_entry->is_object) {
#ifndef __DARLING__
			assert(named_entry->backing.copy->cpy_hdr.nentries == 1);
#endif // __DARLING__
			vm_map_copy_discard(named_entry->backing.copy);
		} else {
			assert(named_entry->backing.copy == VM_MAP_COPY_NULL);
		}

		named_entry_unlock(named_entry);
		named_entry_lock_destroy(named_entry);

#if VM_NAMED_ENTRY_LIST
		lck_mtx_lock_spin(&vm_named_entry_list_lock_data);
		queue_remove(&vm_named_entry_list, named_entry,
		    vm_named_entry_t, named_entry_list);
		assert(vm_named_entry_count > 0);
		vm_named_entry_count--;
		lck_mtx_unlock(&vm_named_entry_list_lock_data);
#endif /* VM_NAMED_ENTRY_LIST */

		kfree(named_entry, sizeof(struct vm_named_entry));
	} else {
		named_entry_unlock(named_entry);
	}
}

// </copied>

// <copied from="xnu://7195.141.2/osfmk/vm/vm_map.c">

void
vm_map_read_deallocate(
	vm_map_read_t      map)
{
	vm_map_deallocate((vm_map_t)map);
}

/*
 *	Routine:	convert_port_entry_to_map
 *	Purpose:
 *		Convert from a port specifying an entry or a task
 *		to a map. Doesn't consume the port ref; produces a map ref,
 *		which may be null.  Unlike convert_port_to_map, the
 *		port may be task or a named entry backed.
 *	Conditions:
 *		Nothing locked.
 */


vm_map_t
convert_port_entry_to_map(
	ipc_port_t      port)
{
	vm_map_t map;
	vm_named_entry_t        named_entry;
	uint32_t        try_failed_count = 0;

	if (IP_VALID(port) && (ip_kotype(port) == IKOT_NAMED_ENTRY)) {
		while (TRUE) {
			ip_lock(port);
			if (ip_active(port) && (ip_kotype(port)
			    == IKOT_NAMED_ENTRY)) {
				named_entry =
				    (vm_named_entry_t) ip_get_kobject(port);
				if (!(lck_mtx_try_lock(&(named_entry)->Lock))) {
					ip_unlock(port);

					try_failed_count++;
					mutex_pause(try_failed_count);
					continue;
				}
				named_entry->ref_count++;
				lck_mtx_unlock(&(named_entry)->Lock);
				ip_unlock(port);
				if ((named_entry->is_sub_map) &&
				    (named_entry->protection
				    & VM_PROT_WRITE)) {
					map = named_entry->backing.map;
#ifndef __DARLING__
					if (map->pmap != PMAP_NULL) {
						if (map->pmap == kernel_pmap) {
							panic("userspace has access "
							    "to a kernel map %p", map);
						}
						pmap_require(map->pmap);
					}
#endif // __DARLING__
				} else {
					mach_destroy_memory_entry(port);
					return VM_MAP_NULL;
				}
				vm_map_reference(map);
				mach_destroy_memory_entry(port);
				break;
			} else {
				return VM_MAP_NULL;
			}
		}
	} else {
		map = convert_port_to_map(port);
	}

	return map;
}

// </copied>
