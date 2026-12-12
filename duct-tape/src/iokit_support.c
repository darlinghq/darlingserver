// the parts of osfmk, bsd and pexpert that IOKit uses and that darlingserver does not otherwise build.
//
// darlingserver is a user-space process standing in for the kernel. it has no physical memory, page tables,
// VM objects or pagers, no kernel console, no commpage, no device tree from a booter and no file system
// of its own, and it never sleeps. the functions here give IOKit the answers that follow from that;
// the ones that only matter for something darlingserver cannot do say so where they are.

#include <darlingserver/duct-tape.h>
#include <darlingserver/duct-tape/stubs.h>
#include <darlingserver/duct-tape/log.h>
#include <darlingserver/duct-tape/task.h>

#include <kern/debug.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/task.h>
#include <kern/thread.h>
#include <kern/kalloc.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>
#include <vm/vm_pageout.h>
#include <vm/vm_protos.h>
#include <vm/vm_fault.h>
#include <vm/pmap.h>
#include <mach/memory_object_types.h>
#include <mach/vm_param.h>
#include <i386/machine_routines.h>
#include <i386/misc_protos.h>
#include <i386/pmCPU.h>
#include <i386/commpage/commpage.h>
#include <console/serial_protos.h>
#include <pexpert/pexpert.h>
#include <libkern/os/log.h>
#include <sys/kdebug_kernel.h>
#include <sys/kauth.h>
#include <sys/codesign.h>
#include <sys/ubc.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <sys/syslog.h>
#include <sys/errno.h>

#include <stdarg.h>
#include <string.h>

extern struct proc* current_proc(void);

int vsnprintf(char* buffer, size_t size, const char* format, va_list args);
void* calloc(size_t count, size_t size);
void free(void* pointer);

//
// formatted output
//
// kernel format strings may carry os_log annotations ("%{public}s"); the host's formatter does not know them,
// so they are removed before formatting.
//

static void dtape_strip_log_annotations(const char* format, char* out, size_t out_size) {
	size_t used = 0;

	while (*format && used + 1 < out_size) {
		if (format[0] == '%' && format[1] == '{') {
			const char* end = strchr(format + 2, '}');
			if (end) {
				out[used++] = '%';
				format = end + 1;
				continue;
			}
		}
		out[used++] = *format++;
	}
	out[used] = '\0';
};

static void dtape_vformat(char* buffer, size_t size, const char* format, va_list args) {
	char clean_format[1024];
	dtape_strip_log_annotations(format, clean_format, sizeof(clean_format));
	vsnprintf(buffer, size, clean_format, args);
};

// the default log handle; only its address is used
struct os_log_s {
	int unused;
};

struct os_log_s _os_log_default;

static dtape_log_level_t dtape_log_level_for_type(os_log_type_t type) {
	switch (type) {
		case OS_LOG_TYPE_ERROR:
		case OS_LOG_TYPE_FAULT:
			return dtape_log_level_error;
		case OS_LOG_TYPE_DEBUG:
			return dtape_log_level_debug;
		default:
			return dtape_log_level_info;
	}
};

void os_log_with_args(os_log_t oslog, os_log_type_t type, const char* format, va_list args, void* ret_addr) {
	char message[1024];
	dtape_vformat(message, sizeof(message), format, args);
	dtape_log(dtape_log_level_for_type(type), "%s", message);
};

void _os_log_internal(void* dso, os_log_t log, uint8_t type, const char* message, ...) {
	va_list args;
	va_start(args, message);
	os_log_with_args(log, type, message, args, __builtin_return_address(0));
	va_end(args);
};

// formats into `putc`, one character at a time, and returns the number of characters
int __doprnt(const char* format, va_list arg, void (*putc)(int, void*), void* arg_for_putc, int radix, int is_log) {
	char message[1024];
	int count = 0;
	dtape_vformat(message, sizeof(message), format, arg);
	for (const char* c = message; *c; ++c, ++count) {
		putc(*c, arg_for_putc);
	}
	return count;
};

void _doprnt(const char* format, va_list* arg, void (*lputc)(char), int radix) {
	char message[1024];
	dtape_vformat(message, sizeof(message), format, *arg);
	for (const char* c = message; *c; ++c) {
		lputc(*c);
	}
};

void _doprnt_log(const char* format, va_list* arg, void (*lputc)(char), int radix) {
	_doprnt(format, arg, lputc, radix);
};

// there is no kernel console: what the kernel prints there (e.g. IOLog's copy of its os_log message) is dropped
void console_printbuf_state_init(struct console_printbuf_state* data, int write_on_newline, int can_block) {
	memset(data, 0, sizeof(*data));
};

void console_printbuf_putc(int ch, void* arg) {
};

void console_printbuf_clear(struct console_printbuf_state* info) {
};

void logtime(time_t time) {
};

//
// tracing
//

bool kdebug_debugid_explicitly_enabled(uint32_t debugid) {
	return false;
};

int kernel_debug_string(uint32_t debugid, uint64_t* str_id, const char* str) {
	// kdebug tracing is not supported
	return ENOTSUP;
};

//
// debugging and panics
//

unsigned int debug_boot_arg = 0;
unsigned int panicDebugging = FALSE;
boolean_t coprocessor_paniclog_flush = FALSE;

boolean_t debug_mode_active(void) {
	return FALSE;
};

unsigned panic_active(void) {
	return 0;
};

void extended_debug_log_init(void) {
};

void panic_with_options(unsigned int reason, void* ctx, uint64_t debugger_options_mask, const char* str, ...) {
	char message[1024];
	va_list args;
	va_start(args, str);
	dtape_vformat(message, sizeof(message), str, args);
	va_end(args);
	panic("%s", message);
};

void panic_with_thread_context(unsigned int reason, void* ctx, uint64_t debugger_options_mask, struct thread* th, const char* str, ...) {
	char message[1024];
	va_list args;
	va_start(args, str);
	dtape_vformat(message, sizeof(message), str, args);
	va_end(args);
	panic("%s", message);
};

// stack snapshots of tasks are not supported
int stack_snapshot_from_kernel(int pid, void* buf, uint32_t size, uint64_t flags, uint64_t delta_since_timestamp, uint32_t pagetable_mask, unsigned* bytes_traced) {
	return ENOTSUP;
};

const char* processor_to_datastring(const char* prefix, processor_t target_processor) {
	return prefix;
};

//
// machine
//

boolean_t virtualized = FALSE;

// darlingserver's "kernel" is not loaded from a kernel collection
vm_offset_t vm_kernel_stext = 0;
vm_offset_t vm_kernel_etext = 0;
vm_offset_t kc_highest_nonlinkedit_vmaddr = 0;

boolean_t ml_at_interrupt_context(void) {
	// darlingserver has no interrupts
	return FALSE;
};

boolean_t ml_is_quiescing(void) {
	return FALSE;
};

void ml_set_maxbusdelay(uint32_t mdelay) {
};

void ml_set_maxintdelay(uint64_t mdelay) {
};

boolean_t preemption_enabled(void) {
	return TRUE;
};

int pmCPUControl(uint32_t cmd, void* datap) {
	// CPU power management is the host's
	return -1;
};

void post_sys_powersource(int on_battery) {
};

int sync_internal(void) {
	// darlingserver has no file system buffers of its own to write back
	return 0;
};

// the commpage belongs to the host's processes; darlingserver does not publish one
void commpage_set_timestamp(uint64_t abstime, uint64_t sec, uint64_t frac, uint64_t scale, uint64_t tick_per_sec) {
};

void commpage_update_mach_continuous_time(uint64_t sleeptime) {
};

//
// threads
//

boolean_t thread_has_thread_name(thread_t th) {
	return FALSE;
};

uint16_t thread_set_tag(thread_t thread, uint16_t tag) {
	return __atomic_fetch_or(&thread->thread_tag, tag, __ATOMIC_RELAXED);
};

uint64_t thread_get_runtime_self(void) {
	// per-thread CPU time is not accounted for darlingserver's threads
	return 0;
};

lck_spin_t* lck_spin_alloc_init(lck_grp_t* grp, lck_attr_t* attr) {
	lck_spin_t* lock = kalloc(sizeof(*lock));
	if (lock) {
		lck_spin_init(lock, grp, attr);
	}
	return lock;
};

void lck_spin_free(lck_spin_t* lock, lck_grp_t* grp) {
	lck_spin_destroy(lock, grp);
	kfree(lock, sizeof(*lock));
};

//
// credentials and code signing
//

kauth_cred_t kauth_cred_proc_ref(proc_t procp) {
	// darlingserver keeps no credential objects (a task's IDs are in its audit token)
	return NULL;
};

void kauth_cred_unref(kauth_cred_t* credp) {
	*credp = NULL;
};

// code signatures are not loaded, so no process has entitlements
int cs_entitlements_dictionary_copy(struct proc* p, void** entitlements) {
	*entitlements = NULL;
	return EINVAL;
};

int cs_entitlements_blob_get(proc_t p, void** out_start, size_t* out_length) {
	*out_start = NULL;
	*out_length = 0;
	return EINVAL;
};

//
// files
//
// IOKit opens files only to save sleep/wake diagnostics and hibernation images, neither of which exists here
//

vfs_context_t vfs_context_current(void) {
	return NULL;
};

vfs_context_t vfs_context_create(vfs_context_t ctx) {
	return NULL;
};

int vfs_context_rele(vfs_context_t ctx) {
	return 0;
};

proc_t vfs_context_proc(vfs_context_t ctx) {
	return current_proc();
};

kauth_cred_t vfs_context_ucred(vfs_context_t ctx) {
	return NULL;
};

errno_t vnode_open(const char* path, int fmode, int cmode, int flags, vnode_t* vpp, vfs_context_t ctx) {
	return ENOTSUP;
};

errno_t vnode_close(vnode_t vp, int flags, vfs_context_t ctx) {
	return ENOTSUP;
};

int vnode_getattr(vnode_t vp, struct vnode_attr* vap, vfs_context_t ctx) {
	return ENOTSUP;
};

int vnode_setattr(vnode_t vp, struct vnode_attr* vap, vfs_context_t ctx) {
	return ENOTSUP;
};

int vn_rdwr(enum uio_rw rw, struct vnode* vp, caddr_t base, int len, off_t offset, enum uio_seg segflg, int ioflg, kauth_cred_t cred, int* aresid, proc_t p) {
	return ENOTSUP;
};

uio_t uio_duplicate(uio_t a_uio) {
	return NULL;
};

void uio_free(uio_t a_uio) {
};

int uio_getiov(uio_t a_uio, int a_index, user_addr_t* a_baseaddr_p, user_size_t* a_length_p) {
	return -1;
};

//
// physical memory, VM objects and pagers
//
// darlingserver's memory is ordinary host memory: there are no physical pages to wire, look up or map,
// and no VM objects, named entries, UPLs or device pagers. IOKit's memory descriptors cannot prepare
// (wire) memory or create mappings from them; the operations report that.
//

pmap_t kernel_pmap = NULL;
uint64_t max_mem = 0;
vm_tag_t gIOSurfaceTag = VM_KERN_MEMORY_NONE;

ppnum_t pmap_find_phys(pmap_t map, addr64_t va) {
	return 0;
};

void pmap_set_noencrypt(ppnum_t pn) {
};

void pmap_clear_noencrypt(ppnum_t pn) {
};

void bzero_phys(addr64_t phys_address, uint32_t length) {
	dtape_stub_unsafe("no physical memory");
};

kern_return_t copypv(addr64_t source, addr64_t sink, unsigned int size, int which) {
	return KERN_NOT_SUPPORTED;
};

void dcache_incoherent_io_flush64(addr64_t pa, unsigned int count) {
};

void dcache_incoherent_io_store64(addr64_t pa, unsigned int count) {
};

vm_offset_t ml_static_ptovirt(vm_offset_t paddr) {
	return 0;
};

void ml_static_mfree(vm_offset_t vaddr, vm_size_t size) {
};

kern_return_t kmem_alloc_contig(vm_map_t map, vm_offset_t* addrp, vm_size_t size, vm_offset_t mask, ppnum_t max_pnum, ppnum_t pnum_mask, kma_flags_t flags, vm_tag_t tag) {
	// physically contiguous memory does not exist
	return KERN_RESOURCE_SHORTAGE;
};

void kern_allocation_update_size(kern_allocation_name_t allocation, int64_t delta) {
};

void kern_allocation_update_subtotal(kern_allocation_name_t allocation, uint32_t subtag, int64_t delta) {
};

boolean_t NEED_TO_HARD_THROTTLE_THIS_TASK(void) {
	return FALSE;
};

kern_return_t vm_pageout_wait(uint64_t deadline) {
	return KERN_SUCCESS;
};

vm_map_offset_t vm_map_page_mask(vm_map_t map) {
	return PAGE_MASK;
};

boolean_t vm_map_is_64bit(vm_map_t map) {
	return map->dtape_task ? task_has_64Bit_addr(&map->dtape_task->xnu_task) : TRUE;
};

kern_return_t vm_map_range_physical_size(vm_map_t map, vm_map_address_t start, mach_vm_size_t size, mach_vm_size_t* phys_size) {
	*phys_size = vm_map_round_page(start + size, PAGE_MASK) - vm_map_trunc_page(start, PAGE_MASK);
	return KERN_SUCCESS;
};

kern_return_t vm_map_create_upl(vm_map_t map, vm_map_address_t offset, upl_size_t* upl_size, upl_t* upl, upl_page_info_array_t page_list, unsigned int* count, upl_control_flags_t* flags, vm_tag_t tag) {
	return KERN_NOT_SUPPORTED;
};

kern_return_t memory_object_iopl_request(ipc_port_t port, memory_object_offset_t offset, upl_size_t* upl_size, upl_t* upl_ptr, upl_page_info_array_t user_page_list, unsigned int* page_list_count, upl_control_flags_t* flags, vm_tag_t tag) {
	return KERN_NOT_SUPPORTED;
};

// no UPL is ever created, so none of these is reached with one
void upl_deallocate(upl_t upl) {
	dtape_stub_unsafe("no UPLs");
};

kern_return_t upl_abort(upl_t upl, int error) {
	dtape_stub_unsafe("no UPLs");
};

kern_return_t upl_commit(upl_t upl, upl_page_info_t* page_list, mach_msg_type_number_t count) {
	dtape_stub_unsafe("no UPLs");
};

kern_return_t upl_transpose(upl_t upl1, upl_t upl2) {
	dtape_stub_unsafe("no UPLs");
};

void upl_set_referenced(upl_t upl, boolean_t value) {
	dtape_stub_unsafe("no UPLs");
};

upl_size_t upl_get_size(upl_t upl) {
	dtape_stub_unsafe("no UPLs");
};

ppnum_t upl_get_highest_page(upl_t upl) {
	dtape_stub_unsafe("no UPLs");
};

vm_object_offset_t upl_get_data_offset(upl_t upl) {
	dtape_stub_unsafe("no UPLs");
};

void* upl_get_internal_vectorupl(upl_t upl) {
	dtape_stub_unsafe("no UPLs");
};

upl_page_info_t* upl_get_internal_vectorupl_pagelist(upl_t upl) {
	dtape_stub_unsafe("no UPLs");
};

vm_size_t upl_offset_to_pagelist = 0;

vm_size_t upl_get_internal_pagelist_offset(void) {
	return 0;
};

void iopl_valid_data(upl_t upl_ptr, vm_tag_t tag) {
	dtape_stub_unsafe("no UPLs");
};

kern_return_t mach_make_memory_entry(vm_map_t target_map, vm_size_t* size, vm_offset_t offset, vm_prot_t permission, ipc_port_t* object_handle, ipc_port_t parent_entry) {
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_make_memory_entry_internal(vm_map_t target_map, memory_object_size_t* size, memory_object_offset_t offset, vm_prot_t permission, vm_named_entry_kernel_flags_t vmne_kflags, ipc_port_t* object_handle, ipc_port_t parent_handle) {
	return KERN_NOT_SUPPORTED;
};

kern_return_t mach_memory_entry_map_size(ipc_port_t entry_port, vm_map_t map, memory_object_offset_t offset, memory_object_offset_t size, mach_vm_size_t* map_size) {
	return KERN_NOT_SUPPORTED;
};

kern_return_t memory_entry_purgeable_control_internal(ipc_port_t entry_port, vm_purgable_t control, int* state) {
	return KERN_NOT_SUPPORTED;
};

kern_return_t memory_entry_check_for_adjustment(vm_map_t src_map, ipc_port_t port, vm_map_offset_t* overmap_start, vm_map_offset_t* overmap_end) {
	*overmap_start = 0;
	*overmap_end = 0;
	return KERN_NOT_SUPPORTED;
};

kern_return_t vm_map_enter_mem_object(vm_map_t map, vm_map_offset_t* address, vm_map_size_t size, vm_map_offset_t mask, int flags, vm_map_kernel_flags_t vmk_flags, vm_tag_t tag, ipc_port_t port, vm_object_offset_t offset, boolean_t needs_copy, vm_prot_t cur_protection, vm_prot_t max_protection, vm_inherit_t inheritance) {
	return KERN_NOT_SUPPORTED;
};

kern_return_t vm_map_enter_mem_object_prefault(vm_map_t map, vm_map_offset_t* address, vm_map_size_t size, vm_map_offset_t mask, int flags, vm_map_kernel_flags_t vmk_flags, vm_tag_t tag, ipc_port_t port, vm_object_offset_t offset, vm_prot_t cur_protection, vm_prot_t max_protection, upl_page_list_ptr_t page_list, unsigned int page_list_count) {
	return KERN_NOT_SUPPORTED;
};

memory_object_t device_pager_setup(memory_object_t device, uintptr_t device_handle, vm_size_t size, int flags) {
	return MEMORY_OBJECT_NULL;
};

kern_return_t device_pager_populate_object(memory_object_t device, memory_object_offset_t offset, ppnum_t page_num, vm_size_t size) {
	return KERN_NOT_SUPPORTED;
};

void device_pager_deallocate(memory_object_t device) {
};

// nor any page lists: allocating one fails, so none is ever walked or freed
kern_return_t vm_page_alloc_list(int page_count, kma_flags_t flags, vm_page_t* list) {
	*list = VM_PAGE_NULL;
	return KERN_RESOURCE_SHORTAGE;
};

void vm_page_free_list(vm_page_t mem, boolean_t prepare_object) {
	dtape_stub_unsafe("no physical pages");
};

void vm_page_set_offset(vm_page_t page, vm_object_offset_t offset) {
	dtape_stub_unsafe("no physical pages");
};

vm_object_offset_t vm_page_get_offset(vm_page_t page) {
	dtape_stub_unsafe("no physical pages");
};

ppnum_t vm_page_get_phys_page(vm_page_t page) {
	dtape_stub_unsafe("no physical pages");
};

vm_page_t vm_page_get_next(vm_page_t page) {
	dtape_stub_unsafe("no physical pages");
};

kern_return_t vm_fault(vm_map_t map, vm_map_offset_t vaddr, vm_prot_t fault_type, boolean_t change_wiring, vm_tag_t wire_tag, int interruptible, pmap_t pmap, vm_map_offset_t pmap_addr) {
	return KERN_NOT_SUPPORTED;
};

//
// pexpert
//

clock_frequency_info_t gPEClockFrequencyInfo;

boolean_t PE_get_default(const char* property_name, void* property_ptr, unsigned int max_property) {
	// there are no platform defaults
	return FALSE;
};

int PE_current_console(PE_Video* info) {
	// there is no boot console
	return -1;
};

int PE_initialize_console(PE_Video* newInfo, int op) {
	return -1;
};

void PE_sync_panic_buffers(void) {
};

//
// a string function from BSD's libc that the host's libc does not have:
// the first occurrence of `find` in the first `slen` characters of `s`
//

const char* strnstr(const char* s, const char* find, size_t slen) {
	size_t find_length = strlen(find);

	if (find_length == 0) {
		return s;
	}

	for (; slen >= find_length && *s; ++s, --slen) {
		if (*s == *find && strncmp(s, find, find_length) == 0) {
			return s;
		}
	}

	return NULL;
};
