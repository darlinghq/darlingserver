#!/usr/bin/env bash
# Build the real mach_vm_remap_external_shared() and dtape_map_find_shared_entries_locked()
# mach_vm_remap_external() and the piecewise remap code from duct-tape/src/memory.c. Check
# that shared remaps reuse existing objects, even when the source contains several mappings,
# and that a fixed remap into page 0 is refused.
# Usage: tests/remap-shared-subrange.sh [git revision]
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -ge 1 ]]; then
    source=$(git -C "$root" show "$1:duct-tape/src/memory.c")
else
    source=$(cat "$root/duct-tape/src/memory.c")
fi
# Each function from its definition line to its closing "};".
extract() {
    awk -v sig="^(static )?[a-z_]+ $1\\\\(" '
        $0 ~ sig { grab = 1 }
        grab { print }
        grab && /^};$/ { exit }
    ' <<<"$source"
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat >"$work/harness.c" <<'C'
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d)\n", #c, __LINE__); exit(1); } } while (0)
/* Values from duct-tape/xnu/osfmk/mach/kern_return.h, mach/vm_prot.h and mach/vm_statistics.h. */
#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_RESOURCE_SHORTAGE 6
#define KERN_NO_SPACE 3
#define KERN_NOT_SUPPORTED 46
#define VM_PROT_NONE 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_PROT_ALL 7
#define VM_FLAGS_ANYWHERE 0x0001
#define VM_FLAGS_OVERWRITE 0x4000
#define VM_FLAGS_RETURN_DATA_ADDR 0x100000
#define VM_INHERIT_DEFAULT 0
#define IP_NULL NULL
#define FALSE 0
#define TRUE 1
typedef int kern_return_t, vm_prot_t, boolean_t;
typedef unsigned int vm_inherit_t;
typedef uint64_t mach_vm_offset_t, mach_vm_size_t, vm_map_address_t;
/* duct-tape/include/darlingserver/duct-tape/types.h */
typedef enum { dtape_memory_protection_read = 1 << 0, dtape_memory_protection_write = 1 << 1, dtape_memory_protection_execute = 1 << 2 } dtape_memory_protection_t;
typedef struct { uintptr_t start_address; uint64_t page_count, map_offset, device, inode; dtape_memory_protection_t protection; bool shared; } dtape_memory_region_info_t;
typedef enum { dtape_memory_flag_none = 0, dtape_memory_flag_fixed = 1 << 0, dtape_memory_flag_overwrite = 1 << 1 } dtape_memory_flags_t;

/* Stand-ins for the shared-entry bookkeeping (an RB tree in darlingserver; a sorted array is enough here). */
typedef struct { int refcount; int memfd; uint64_t size; } dtape_map_shared_descriptor_t;
typedef struct dtape_map_shared_entry { uint64_t address, size, page_offset; dtape_map_shared_descriptor_t* descriptor; } dtape_map_shared_entry_t;
struct entry_set { size_t count; dtape_map_shared_entry_t* entries[32]; };
#define RB_FOREACH(entry, name, set) for (size_t i_ = 0; i_ < (set)->count && ((entry) = (set)->entries[i_], 1); i_++)
struct dtape_task { void* context; };
typedef struct dtape_map { struct dtape_task* dtape_task; struct entry_set shared_entries; int shared_entry_lock; } dtape_map_t, *vm_map_t;
static void dtape_mutex_lock(int* m) { (void)m; }
static void dtape_mutex_unlock(int* m) { (void)m; }

static uint64_t page_size(void) { return (uint64_t)sysconf(_SC_PAGESIZE); }
#define mach_vm_round_page(x) (((x) + page_size() - 1) & ~(page_size() - 1))
#define mach_vm_trunc_page(x) ((x) & ~(page_size() - 1))
/* duct-tape's maps have the host's page size */
#define VM_MAP_PAGE_MASK(map) (page_size() - 1)
#define vm_map_round_page(x, mask) (((x) + (mask)) & ~(mask))
#define vm_map_trunc_page(x, mask) ((x) & ~(mask))
static uint64_t dtape_byte_count_to_page_count_round_up(uint64_t bytes) { return (bytes + page_size() - 1) / page_size(); }

static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_create(int memfd, uint64_t size) {
    dtape_map_shared_descriptor_t* desc = malloc(sizeof(*desc));
    desc->refcount = 1;
    desc->memfd = memfd;
    desc->size = size;
    return desc;
}
static void dtape_map_shared_descriptor_retain(dtape_map_shared_descriptor_t* desc) { desc->refcount++; }
static void dtape_map_shared_descriptor_release(dtape_map_shared_descriptor_t* desc) {
    if (--desc->refcount == 0) {
        close(desc->memfd);
        free(desc);
    }
}
static dtape_map_shared_entry_t* dtape_map_shared_entry_create(uint64_t address, uint64_t size, uint64_t page_offset, dtape_map_shared_descriptor_t* desc) {
    dtape_map_shared_entry_t* entry = malloc(sizeof(*entry));
    *entry = (dtape_map_shared_entry_t){ address, size, page_offset, desc };
    dtape_map_shared_descriptor_retain(desc);
    return entry;
}
static void dtape_map_shared_entry_destroy(dtape_map_shared_entry_t* entry) {
    dtape_map_shared_descriptor_release(entry->descriptor);
    free(entry);
}
static dtape_map_shared_entry_t* last_inserted;
static struct entry_set* tracked_entries;
static void dtape_map_insert_shared_entry(dtape_map_t* map, dtape_map_shared_entry_t* entry) {
    struct entry_set* set = &map->shared_entries;
    size_t i = set->count++;
    CHECK(set->count <= sizeof(set->entries) / sizeof(*set->entries));
    while (i > 0 && set->entries[i - 1]->address > entry->address) {
        set->entries[i] = set->entries[i - 1];
        i--;
    }
    set->entries[i] = entry;
    last_inserted = entry;
}

static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_find(uint64_t device, uint64_t inode) {
    for (size_t i = 0; i < tracked_entries->count; ++i) {
        dtape_map_shared_descriptor_t* desc = tracked_entries->entries[i]->descriptor;
        struct stat st;
        CHECK(fstat(desc->memfd, &st) == 0);
        if (st.st_dev == device && st.st_ino == inode) {
            dtape_map_shared_descriptor_retain(desc);
            return desc;
        }
    }
    return NULL;
}

static dtape_map_shared_descriptor_t* dtape_memory_entry_descriptor_create(uint64_t size, void** mapping) {
    int fd = memfd_create("darling-remap-test", MFD_CLOEXEC);
    CHECK(fd >= 0 && ftruncate(fd, size) == 0);
    *mapping = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(*mapping != MAP_FAILED);
    return dtape_map_shared_descriptor_create(fd, size);
}

/* The "task" is this process: its memory is accessed directly. */
/* Where the next "anywhere" mapping goes, if set: lets the test place it the way Linux places it in a guest. */
static uintptr_t next_anywhere;
static bool fail_second_piece;
static uintptr_t remap_reservation;
static bool hook_region_info(void* ctx, uintptr_t address, dtape_memory_region_info_t* info) {
    (void)ctx;
    FILE* maps = fopen("/proc/self/maps", "r");
    CHECK(maps);
    char line[1024], perms[5];
    unsigned long start, end, offset, inode;
    unsigned major, minor;
    bool found = false;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%lx-%lx %4s %lx %x:%x %lu", &start, &end, perms, &offset,
                &major, &minor, &inode) != 7 || address < start || address >= end)
            continue;
        int prot = (perms[0] == 'r' ? dtape_memory_protection_read : 0) |
            (perms[1] == 'w' ? dtape_memory_protection_write : 0) |
            (perms[2] == 'x' ? dtape_memory_protection_execute : 0);
        *info = (dtape_memory_region_info_t){start, (end - start) / page_size(), offset,
            makedev(major, minor), inode, prot, perms[3] == 's'};
        found = true;
        break;
    }
    fclose(maps);
    return found;
}
static uintptr_t hook_map_file(void* ctx, int fd, uint64_t page_count, int prot, uintptr_t address, uint64_t page_offset, dtape_memory_flags_t flags) {
    (void)ctx;
    if (fail_second_piece && address == remap_reservation + page_size()) {
        dtape_memory_region_info_t first_piece;
        CHECK(remap_reservation && hook_region_info(NULL, remap_reservation, &first_piece) && first_piece.shared);
        return 0;
    }
    if (!(flags & dtape_memory_flag_fixed) && next_anywhere) {
        address = next_anywhere;
        flags |= dtape_memory_flag_fixed;
        next_anywhere = 0;
    }
    void* p = mmap((void*)address, page_count * page_size(), prot, MAP_SHARED | ((flags & dtape_memory_flag_fixed) ? MAP_FIXED : 0), fd, page_offset * page_size());
    return p == MAP_FAILED ? 0 : (uintptr_t)p;
}
static int hook_free_pages(void* ctx, uintptr_t address, size_t count) {
    return munmap((void*)address, count * page_size());
}
/* Set: this page changes protection while the pieces are being collected, as when another thread commits it. */
static void* change_on_read;
static bool hook_read_protected(void* ctx, uintptr_t address, void* to, size_t length) {
    (void)ctx;
    int fd = open("/proc/self/mem", O_RDONLY);
    CHECK(fd >= 0);
    bool done = pread(fd, to, length, address) == (ssize_t)length;
    if (change_on_read) {
        CHECK(mprotect(change_on_read, page_size(), PROT_READ) == 0);
        change_on_read = NULL;
    }
    close(fd);
    return done;
}
/* The copying remap: only counted, to see that a refused request reaches none of it. */
typedef struct vm_map_copy { uint64_t size; } *vm_map_copy_t;
static unsigned allocate_calls;
static uintptr_t hook_allocate_pages(void* ctx, size_t count, int prot, uintptr_t address, dtape_memory_flags_t flags) {
    allocate_calls++;
    return 0;
}
static int hook_change_protection(void* ctx, uintptr_t address, size_t count, int prot, bool keep) { return 0; }
static kern_return_t vm_map_copyin(vm_map_t map, uint64_t address, uint64_t size, int destroy, vm_map_copy_t* copy) {
    static struct vm_map_copy made;
    made.size = size;
    *copy = &made;
    return KERN_SUCCESS;
}
static kern_return_t vm_map_copy_overwrite(vm_map_t map, uint64_t address, vm_map_copy_t copy, uint64_t size, int interruptible) { return KERN_SUCCESS; }
static void vm_map_copy_discard(vm_map_copy_t copy) { (void)copy; }
#define VM_MAP_NULL ((vm_map_t)NULL)
static struct {
    bool (*task_read_protected_memory)(void*, uintptr_t, void*, size_t);
    bool (*task_get_memory_region_info)(void*, uintptr_t, dtape_memory_region_info_t*);
    uintptr_t (*task_map_file)(void*, int, uint64_t, int, uintptr_t, uint64_t, dtape_memory_flags_t);
    int (*task_free_pages)(void*, uintptr_t, size_t);
    uintptr_t (*task_allocate_pages)(void*, size_t, int, uintptr_t, dtape_memory_flags_t);
    int (*task_change_protection)(void*, uintptr_t, size_t, int, bool);
} hooks = { hook_read_protected, hook_region_info, hook_map_file, hook_free_pages, hook_allocate_pages, hook_change_protection }, *dtape_hooks = &hooks;
static uintptr_t dtape_task_map_pages(vm_map_t map, dtape_map_shared_descriptor_t* desc,
        size_t count, int prot, uintptr_t addr, uint64_t offset, dtape_memory_flags_t flags) {
    return hook_map_file(map->dtape_task->context, desc->memfd, count, prot, addr, offset, flags);
}
static kern_return_t mach_vm_map_external(vm_map_t map, mach_vm_offset_t* address, size_t size,
        mach_vm_offset_t mask, int flags, void* port, uint64_t offset, int copy,
        int current, int maximum, vm_inherit_t inherit) {
    CHECK(!port && !offset && !copy && current == VM_PROT_NONE &&
        maximum == VM_PROT_ALL && inherit == VM_INHERIT_DEFAULT);
    int mmap_flags = MAP_PRIVATE | MAP_ANONYMOUS;
    if (!(flags & VM_FLAGS_ANYWHERE))
        mmap_flags |= flags & VM_FLAGS_OVERWRITE ? MAP_FIXED : MAP_FIXED_NOREPLACE;
    uint64_t padding = (flags & VM_FLAGS_ANYWHERE) ? (mask | (page_size() - 1)) + 1 - page_size() : 0;
    void* allocated = mmap((void*)*address, size + padding, current, mmap_flags, -1, 0);
    if (allocated == MAP_FAILED)
        return KERN_NO_SPACE;
    *address = (uintptr_t)allocated;
    if (padding) {
        uintptr_t aligned = (*address + mask) & ~mask;
        size_t leading = aligned - *address;
        if (leading)
            CHECK(munmap(allocated, leading) == 0);
        if (padding > leading)
            CHECK(munmap((void*)(aligned + size), padding - leading) == 0);
        *address = aligned;
    }
    if (fail_second_piece && (flags & VM_FLAGS_ANYWHERE))
        remap_reservation = *address;
    return KERN_SUCCESS;
}
static vm_prot_t dtape_prot_from_region(int prot) { return prot; }
static int dtape_linux_protection(vm_prot_t prot) { return prot; }
#define kernel_map ((vm_map_t)NULL)
static kern_return_t copyinmap(vm_map_t map, uintptr_t from, void* to, size_t length) {
    (void)map;
    memcpy(to, (void*)from, length);
    return KERN_SUCCESS;
}
/* Dropping entries the task no longer maps is tested by remap-record-sweep.sh. */
static __attribute__((unused)) void dtape_map_sweep_shared_entries(dtape_map_t* map, uint64_t address, uint64_t size) { (void)map; (void)address; (void)size; }
#define dtape_log_error(...) fprintf(stderr, __VA_ARGS__)
/* In darlingserver this logs and the call goes on. */
#define dtape_stub_safe(...) fprintf(stderr, "%s: dtape_stub_safe\n", __func__)
/* In darlingserver this logs and reaches __builtin_unreachable(): the server dies. */
#define dtape_stub_unsafe(...) (fprintf(stderr, "FAIL: %s reaches dtape_stub_unsafe (server abort)\n", __func__), exit(1))
C
if [[ $source == *'typedef struct dtape_remap_piece {'* ]]; then
    sed -n '/^static dtape_map_shared_descriptor_t\* dtape_descriptor_for_region(/,/^};$/p' <<<"$source" >>"$work/harness.c"
    sed -n '/^typedef struct dtape_remap_piece {/,/^static kern_return_t mach_vm_remap_external_shared(/p' <<<"$source" |
        sed '$d' >>"$work/harness.c"
fi
for fn in dtape_map_find_shared_entries_locked mach_vm_remap_external_shared mach_vm_remap_external; do
    body=$(extract "$fn")
    [[ -n $body ]] || { echo "$fn not found" >&2; exit 2; }
    printf '%s\n' "$body" >>"$work/harness.c"
done
cat >>"$work/harness.c" <<'C'

static kern_return_t remap(vm_map_t map, mach_vm_offset_t* address, mach_vm_size_t size, mach_vm_offset_t source) {
    vm_prot_t cur = VM_PROT_NONE, max = VM_PROT_NONE;
    *address = 0;
    return mach_vm_remap_external_shared(map, address, size, 0, VM_FLAGS_ANYWHERE, map, source, &cur, &max, 0);
}

/* A fixed remap into page 0: refused before anything is mapped, after the size is checked. */
static void page_zero(vm_map_t map, uintptr_t source) {
    const uint64_t ps = page_size();
    const struct { uint64_t size; kern_return_t want; } cases[] = {
        { ps, KERN_INVALID_ADDRESS }, { 0, KERN_INVALID_ARGUMENT }, { (uint64_t)-1, KERN_INVALID_ARGUMENT } };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        for (int copy = 0; copy <= 1; ++copy) {
            mach_vm_offset_t target = 0;
            vm_prot_t cur = VM_PROT_NONE, max = VM_PROT_NONE;
            dtape_memory_region_info_t region;
            allocate_calls = 0;
            kern_return_t kr = mach_vm_remap_external(map, &target, cases[i].size, 0, VM_FLAGS_OVERWRITE,
                map, source, copy, &cur, &max, VM_INHERIT_DEFAULT);
            bool mapped = hook_region_info(NULL, 0, &region);
            if (kr != cases[i].want || allocate_calls || mapped)
                fprintf(stderr, "size %#llx copy %d: kr %d, %u allocate calls, page 0 %s\n",
                    (unsigned long long)cases[i].size, copy, kr, allocate_calls, mapped ? "mapped" : "unmapped");
            CHECK(kr == cases[i].want && !allocate_calls && !mapped);
        }
    }
    puts("PASS: a fixed remap into page 0 is refused, and a bad size is reported first");
}

int main(void) {
    const uint64_t ps = page_size();
    struct dtape_task task = { NULL };
    dtape_map_t map = { .dtape_task = &task };
    tracked_entries = &map.shared_entries;

    /* Linux places a new mapping directly below the previous one, so in a guest the first remap
       ends where the source begins. Reserve room for that layout: [first remap][source]. */
    char* reserved = mmap(NULL, 4 * ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(reserved != MAP_FAILED);
    char* src = mmap(reserved + 2 * ps, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(src == reserved + 2 * ps);
    memset(src, 'a', ps);
    memset(src + ps, 'b', ps);

    /* The first remap shares the whole two-page region (the source becomes shared too). */
    mach_vm_offset_t whole;
    next_anywhere = (uintptr_t)reserved;
    CHECK(remap(&map, &whole, 2 * ps, (uintptr_t)src) == KERN_SUCCESS);
    CHECK(whole + 2 * ps == (uintptr_t)src);
    CHECK(last_inserted->size == 2 * ps);
    CHECK(((char*)whole)[0] == 'a' && ((char*)whole)[ps] == 'b');

    /* Remapping the first page of that region again maps one page of the same object;
       the first remap, which only touches the source, does not overlap it. */
    mach_vm_offset_t first;
    CHECK(remap(&map, &first, ps, (uintptr_t)src) == KERN_SUCCESS);
    CHECK(first != 0 && first != (uintptr_t)src && first != whole);
    CHECK(last_inserted->address == first && last_inserted->size == ps && last_inserted->page_offset == 0);
    CHECK(((char*)first)[0] == 'a' && ((char*)first)[ps - 1] == 'a');

    /* Writes are visible both ways, and through the first remap. */
    ((char*)first)[1] = 'x';
    CHECK(src[1] == 'x' && ((char*)whole)[1] == 'x');
    src[2] = 'y';
    CHECK(((char*)first)[2] == 'y');

    puts("PASS: a shared remap of the first page of a shared region maps one page of the same object");

    page_zero(&map, (uintptr_t)src);

    /* Remap the second page of the old memfd next to a fresh anonymous page. */
    char* grown = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(grown != MAP_FAILED);
    memset(grown + ps, 'c', ps);
    vm_prot_t cur = VM_PROT_NONE, max = VM_PROT_NONE;
    mach_vm_offset_t fixed = (uintptr_t)grown;
    CHECK(mach_vm_remap_external_shared(&map, &fixed, ps, 0, VM_FLAGS_OVERWRITE,
        &map, (uintptr_t)src + ps, &cur, &max, VM_INHERIT_DEFAULT) == KERN_SUCCESS);
    CHECK(fixed == (uintptr_t)grown);
    CHECK(mprotect(grown, ps, PROT_READ) == 0);

    mach_vm_offset_t alias;
    CHECK(remap(&map, &alias, 2 * ps, (uintptr_t)grown) == KERN_SUCCESS);
    volatile char* alias_bytes = (volatile char*)alias;
    volatile char* grown_bytes = grown;
    CHECK(alias_bytes[0] == 'b' && alias_bytes[ps] == 'c');
    src[ps] = 'd';
    alias_bytes[ps] = 'e';
    CHECK(grown_bytes[0] == 'd' && alias_bytes[0] == 'd' && grown_bytes[ps] == 'e');
    grown_bytes[ps] = 'f';
    CHECK(alias_bytes[ps] == 'f');
    dtape_memory_region_info_t region;
    CHECK(hook_region_info(NULL, alias, &region) && region.protection == VM_PROT_READ);
    CHECK(hook_region_info(NULL, alias + ps, &region) && region.protection == (VM_PROT_READ | VM_PROT_WRITE));
    puts("PASS: growing a shared range preserves both objects, the nonzero file offset, and page protections");

    size_t entries_before_failure = map.shared_entries.count;
    fail_second_piece = true;
    mach_vm_offset_t failed;
    CHECK(remap(&map, &failed, 2 * ps, (uintptr_t)grown) == KERN_FAILURE);
    fail_second_piece = false;
    CHECK(failed == 0 && remap_reservation != 0 && map.shared_entries.count == entries_before_failure);
    CHECK(!hook_region_info(NULL, remap_reservation, &region));
    CHECK(!hook_region_info(NULL, remap_reservation + ps, &region));
    CHECK(grown_bytes[0] == 'd' && grown_bytes[ps] == 'f');
    puts("PASS: an anywhere remap removes the destination after partial placement fails");

    const uint64_t alignment_mask = 16 * ps - 1;
    char* alignment_control = mmap(NULL, 2 * ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(alignment_control != MAP_FAILED);
    next_anywhere = (uintptr_t)alignment_control;
    if (!(next_anywhere & alignment_mask))
        next_anywhere += ps;
    mach_vm_offset_t aligned = 0;
    CHECK(mach_vm_remap_external_shared(&map, &aligned, ps, alignment_mask, VM_FLAGS_ANYWHERE,
        &map, (uintptr_t)src, &cur, &max, VM_INHERIT_DEFAULT) == KERN_SUCCESS);
    next_anywhere = 0;
    CHECK(aligned != 0 && !(aligned & alignment_mask));
    ((char*)aligned)[3] = 'z';
    CHECK(src[3] == 'z' && ((char*)whole)[3] == 'z');
    CHECK(munmap((void*)aligned, ps) == 0);
    CHECK(munmap(alignment_control, 2 * ps) == 0);
    puts("PASS: an aligned one-page remap shares the original object");

    CHECK(munmap(grown + ps, ps) == 0);
    mach_vm_offset_t unchanged = alias;
    CHECK(mach_vm_remap_external_shared(&map, &unchanged, 2 * ps, 0, VM_FLAGS_OVERWRITE,
        &map, (uintptr_t)grown, &cur, &max, VM_INHERIT_DEFAULT) == KERN_INVALID_ADDRESS);
    CHECK(unchanged == alias && alias_bytes[0] == 'd' && alias_bytes[ps] == 'f');
    puts("PASS: a hole in the source leaves a fixed destination intact");

    /* A reservation that is only partly committed: pages the task cannot read are remapped like the
       others, keep their protection and contents, and stay shared once they are made accessible. */
    for (int committed = 0; committed <= 1; ++committed) {
        char* partial = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        CHECK(partial != MAP_FAILED);
        memset(partial, 'p', 2 * ps);
        CHECK(mprotect(partial + committed * ps, (2 - committed) * ps, PROT_NONE) == 0);
        mach_vm_offset_t view;
        CHECK(remap(&map, &view, 2 * ps, (uintptr_t)partial) == KERN_SUCCESS);
        CHECK(hook_region_info(NULL, view + ps, &region) && region.protection == 0);
        CHECK(mprotect(partial, 2 * ps, PROT_READ | PROT_WRITE) == 0);
        CHECK(mprotect((void*)view, 2 * ps, PROT_READ | PROT_WRITE) == 0);
        CHECK(partial[ps] == 'p' && ((char*)view)[ps] == 'p');
        ((char*)view)[ps] = 'q';
        CHECK(partial[ps] == 'q');
        CHECK(munmap((void*)view, 2 * ps) == 0);
        CHECK(munmap(partial, 2 * ps) == 0);
    }
    puts("PASS: pages without read access are remapped with their contents");

    /* The protection of a piece changes while it is being collected: the pieces are collected again. */
    char* racing = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(racing != MAP_FAILED);
    memset(racing, 'r', 2 * ps);
    CHECK(mprotect(racing + ps, ps, PROT_NONE) == 0);
    change_on_read = racing;
    mach_vm_offset_t raced;
    CHECK(remap(&map, &raced, 2 * ps, (uintptr_t)racing) == KERN_SUCCESS);
    CHECK(hook_region_info(NULL, raced, &region) && region.protection == VM_PROT_READ);
    CHECK(hook_region_info(NULL, (uintptr_t)racing, &region) && region.protection == VM_PROT_READ);
    CHECK(((char*)raced)[0] == 'r');
    CHECK(munmap((void*)raced, 2 * ps) == 0);
    CHECK(munmap(racing, 2 * ps) == 0);
    puts("PASS: a protection change while the pieces are collected makes them be collected again");

    /* The same while a range with one protection is being copied. */
    /* at an address no earlier case used: the stand-ins do not drop records of unmapped ranges */
    char* uniform = mmap((void*)0x200000000000, 2 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(uniform != MAP_FAILED);
    memset(uniform, 'u', 2 * ps);
    change_on_read = uniform + ps;
    mach_vm_offset_t split;
    CHECK(remap(&map, &split, 2 * ps, (uintptr_t)uniform) == KERN_SUCCESS);
    CHECK(hook_region_info(NULL, (uintptr_t)uniform + ps, &region) && region.protection == VM_PROT_READ);
    CHECK(hook_region_info(NULL, split + ps, &region) && region.protection == VM_PROT_READ);
    CHECK(uniform[ps] == 'u' && ((char*)split)[ps] == 'u');
    CHECK(munmap((void*)split, 2 * ps) == 0);
    CHECK(munmap(uniform, 2 * ps) == 0);
    puts("PASS: a protection change while a range is copied is kept");

    CHECK(munmap((void*)alias, 2 * ps) == 0);
    CHECK(munmap(grown, ps) == 0);
    CHECK(munmap((void*)first, ps) == 0);
    CHECK(munmap(reserved, 4 * ps) == 0);
    for (size_t i = 0; i < map.shared_entries.count; ++i)
        dtape_map_shared_entry_destroy(map.shared_entries.entries[i]);
    return 0;
}
C
${CC:-cc} -std=gnu11 -Wall -Wextra -Wno-unused-parameter -O2 "$work/harness.c" -o "$work/harness"
"$work/harness"
