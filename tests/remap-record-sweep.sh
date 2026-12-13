#!/usr/bin/env bash
# Build the real mach_vm_remap_external_shared() and the shared-entry bookkeeping it uses from
# duct-tape/src/memory.c on the host, and check that a remap shares the task's pages it names, not the
# rest of XNU's (larger) page around them, and that the shared entries of memory the task has unmapped
# are dropped: their memfds are closed while the task lives, and a remap of new memory at an address
# that was shared before shares the new memory. See remap-record-sweep.md.
# Usage: tests/remap-record-sweep.sh [git revision]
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
#include <dirent.h>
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
#define KERN_NO_SPACE 3
#define KERN_FAILURE 5
#define KERN_RESOURCE_SHORTAGE 6
#define KERN_NOT_SUPPORTED 46
#define VM_PROT_NONE 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_PROT_ALL 7
#define VM_FLAGS_ANYWHERE 0x0001
#define VM_FLAGS_OVERWRITE 0x4000
#define VM_FLAGS_RETURN_DATA_ADDR 0x100000
typedef int kern_return_t, vm_prot_t;
typedef unsigned int vm_inherit_t;
typedef uint64_t mach_vm_offset_t, mach_vm_size_t, vm_map_address_t;
/* duct-tape/include/darlingserver/duct-tape/types.h */
typedef enum { dtape_memory_protection_read = 1 << 0, dtape_memory_protection_write = 1 << 1, dtape_memory_protection_execute = 1 << 2 } dtape_memory_protection_t;
typedef struct { uintptr_t start_address; uint64_t page_count, map_offset, device, inode; dtape_memory_protection_t protection; bool shared; } dtape_memory_region_info_t;
typedef enum { dtape_memory_flag_none = 0, dtape_memory_flag_fixed = 1 << 0, dtape_memory_flag_overwrite = 1 << 1 } dtape_memory_flags_t;

/* duct-tape/internal-include/darlingserver/duct-tape/memory.h, with the RB tree replaced by an array sorted by address. */
typedef struct { int refcount; int memfd; uint64_t size, device, inode; bool identified; } dtape_map_shared_descriptor_t;
typedef struct dtape_map_shared_entry { uint64_t address, size, page_offset; dtape_map_shared_descriptor_t* descriptor; uint64_t serial; } dtape_map_shared_entry_t;
struct entry_set { size_t count; dtape_map_shared_entry_t* entries[4096]; };
struct dtape_task { void* context; };
typedef struct dtape_map {
    struct dtape_task* dtape_task;
    struct entry_set shared_entries;
    int shared_entry_lock;
    uint64_t shared_entry_serial;
    size_t shared_entry_count, shared_entry_sweep_at;
} dtape_map_t, *vm_map_t;
#define RB_FOREACH(entry, name, set) for (size_t i_ = 0; i_ < (set)->count && ((entry) = (set)->entries[i_], 1); i_++)
static size_t set_index(struct entry_set* set, uint64_t address) {
    size_t i = 0;
    while (i < set->count && set->entries[i]->address < address) {
        i++;
    }
    return i;
}
static dtape_map_shared_entry_t* set_find(struct entry_set* set, dtape_map_shared_entry_t* key) {
    size_t i = set_index(set, key->address);
    return (i < set->count && set->entries[i]->address == key->address) ? set->entries[i] : NULL;
}
/* like RB_INSERT: returns the entry at the same address and leaves the set as it is, if there is one */
static dtape_map_shared_entry_t* set_insert(struct entry_set* set, dtape_map_shared_entry_t* entry) {
    size_t i = set_index(set, entry->address);
    if (i < set->count && set->entries[i]->address == entry->address) {
        return set->entries[i];
    }
    CHECK(set->count < sizeof(set->entries) / sizeof(*set->entries));
    memmove(&set->entries[i + 1], &set->entries[i], (set->count - i) * sizeof(*set->entries));
    set->entries[i] = entry;
    set->count++;
    return NULL;
}
static void set_remove(struct entry_set* set, dtape_map_shared_entry_t* entry) {
    size_t i = set_index(set, entry->address);
    CHECK(i < set->count && set->entries[i] == entry);
    memmove(&set->entries[i], &set->entries[i + 1], (set->count - i - 1) * sizeof(*set->entries));
    set->count--;
}
#define RB_FIND(name, set, key) set_find((set), (key))
#define RB_INSERT(name, set, entry) set_insert((set), (entry))
#define RB_REMOVE(name, set, entry) set_remove((set), (entry))
static void dtape_mutex_lock(int* m) { (void)m; }
static void dtape_mutex_unlock(int* m) { (void)m; }

static uint64_t page_size(void) { return (uint64_t)sysconf(_SC_PAGESIZE); }
/* XNU's page (PAGE_SIZE) is four of the task's, as on arm64 (16 KiB) on a host with 4 KiB pages. */
static uint64_t xnu_page_size(void) { return 4 * page_size(); }
#define mach_vm_round_page(x) (((x) + xnu_page_size() - 1) & ~(xnu_page_size() - 1))
#define mach_vm_trunc_page(x) ((x) & ~(xnu_page_size() - 1))
/* duct-tape's maps have the host's page size */
#define VM_MAP_PAGE_MASK(map) (page_size() - 1)
#define vm_map_round_page(x, mask) (((x) + (mask)) & ~(mask))
#define vm_map_trunc_page(x, mask) ((x) & ~(mask))
static uint64_t dtape_byte_count_to_page_count_round_up(uint64_t bytes) { return (bytes + page_size() - 1) / page_size(); }

/* As darlingserver's descriptors: identified by what fstat() says about the memfd (the fd_identity hook). */
static dtape_map_shared_descriptor_t* dtape_map_shared_descriptor_create(int memfd, uint64_t size) {
    dtape_map_shared_descriptor_t* desc = calloc(1, sizeof(*desc));
    struct stat st;
    desc->refcount = 1;
    desc->memfd = memfd;
    desc->size = size;
    if (fstat(memfd, &st) == 0) {
        desc->device = ((uint64_t)major(st.st_dev) << 32) | minor(st.st_dev);
        desc->inode = st.st_ino;
        desc->identified = true;
    }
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
    dtape_map_shared_entry_t* entry = calloc(1, sizeof(*entry));
    entry->address = address;
    entry->size = size;
    entry->page_offset = page_offset;
    entry->descriptor = desc;
    dtape_map_shared_descriptor_retain(desc);
    return entry;
}
static void dtape_map_shared_entry_destroy(dtape_map_shared_entry_t* entry) {
    dtape_map_shared_descriptor_release(entry->descriptor);
    free(entry);
}

/* The "task" is this process. Its regions are read from /proc/self/maps, as darlingserver reads a task's. */
static bool hook_region_info(void* ctx, uintptr_t address, dtape_memory_region_info_t* info) {
    (void)ctx;
    FILE* maps = fopen("/proc/self/maps", "r");
    char line[512];
    bool found = false;
    CHECK(maps);
    while (!found && fgets(line, sizeof(line), maps)) {
        unsigned long start, end, offset, inode;
        unsigned int dev_major, dev_minor;
        char perms[5];
        if (sscanf(line, "%lx-%lx %4s %lx %x:%x %lu", &start, &end, perms, &offset, &dev_major, &dev_minor, &inode) != 7 || address < start || address >= end) {
            continue;
        }
        memset(info, 0, sizeof(*info));
        info->start_address = start;
        info->page_count = (end - start) / page_size();
        info->map_offset = offset;
        info->device = ((uint64_t)dev_major << 32) | dev_minor;
        info->inode = inode;
        info->shared = perms[3] == 's';
        info->protection = (perms[0] == 'r' ? dtape_memory_protection_read : 0) | (perms[1] == 'w' ? dtape_memory_protection_write : 0) | (perms[2] == 'x' ? dtape_memory_protection_execute : 0);
        found = true;
    }
    fclose(maps);
    return found;
}
static uintptr_t hook_next_region(void* ctx, uintptr_t address) {
    (void)ctx;
    FILE* maps = fopen("/proc/self/maps", "r");
    char line[512];
    uintptr_t next = 0;
    CHECK(maps);
    while (fgets(line, sizeof(line), maps)) {
        unsigned long start, end;
        if (sscanf(line, "%lx-%lx", &start, &end) == 2 && start > address) {
            next = start;
            break;
        }
    }
    fclose(maps);
    return next;
}
/* Where the next "anywhere" mapping goes, if set: lets the test place it at an address it chose. */
static uintptr_t next_anywhere;
static uintptr_t hook_map_file(void* ctx, int fd, uint64_t page_count, int prot, uintptr_t address, uint64_t page_offset, dtape_memory_flags_t flags) {
    (void)ctx;
    if (!(flags & dtape_memory_flag_fixed) && next_anywhere) {
        address = next_anywhere;
        flags |= dtape_memory_flag_fixed;
        next_anywhere = 0;
    }
    void* p = mmap((void*)address, page_count * page_size(), prot, MAP_SHARED | ((flags & dtape_memory_flag_fixed) ? MAP_FIXED : 0), fd, page_offset * page_size());
    return p == MAP_FAILED ? 0 : (uintptr_t)p;
}
static struct {
    bool (*task_get_memory_region_info)(void*, uintptr_t, dtape_memory_region_info_t*);
    uintptr_t (*task_get_next_region)(void*, uintptr_t);
    uintptr_t (*task_map_file)(void*, int, uint64_t, int, uintptr_t, uint64_t, dtape_memory_flags_t);
} hooks = { hook_region_info, hook_next_region, hook_map_file }, *dtape_hooks = &hooks;
static kern_return_t copyinmap(vm_map_t map, uintptr_t from, void* to, size_t length) {
    (void)map;
    memcpy(to, (void*)from, length);
    return KERN_SUCCESS;
}
#define dtape_log_error(...) fprintf(stderr, __VA_ARGS__)
#define dtape_stub_safe(...) fprintf(stderr, "%s: dtape_stub_safe\n", __func__)
C
# the threshold, if this revision has one
grep -E '^#define DTAPE_SHARED_ENTRY_SWEEP_MIN ' <<<"$source" >>"$work/harness.c" || true
for fn in dtape_map_shared_object_mapped dtape_map_sweep_shared_entries; do
    # not in revisions from before entries were dropped
    extract "$fn" >>"$work/harness.c"
done
for fn in dtape_map_insert_shared_entry_locked dtape_map_insert_shared_entry dtape_map_find_shared_entries_locked mach_vm_remap_external_shared; do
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

static int open_memfds(void) {
    DIR* dir = opendir("/proc/self/fd");
    struct dirent* d;
    int count = 0;
    CHECK(dir);
    while ((d = readdir(dir))) {
        char path[300], target[256];
        ssize_t n;
        snprintf(path, sizeof(path), "/proc/self/fd/%s", d->d_name);
        n = readlink(path, target, sizeof(target) - 1);
        if (n > 0) {
            target[n] = 0;
            count += strstr(target, "memfd:darling-remapped") != NULL;
        }
    }
    closedir(dir);
    return count;
}

/* `pages` pages of reserved (PROT_NONE) address space that start at a boundary of XNU's page, so that a remap that
   rounds to XNU's page stays inside memory the test owns */
static char* reserve(size_t pages) {
    char* p = mmap(NULL, pages * page_size() + xnu_page_size(), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    return (char*)mach_vm_round_page((uintptr_t)p);
}

/* makes the page at `p` private read-write memory */
static char* page_at(char* p) {
    CHECK(mmap(p, page_size(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == p);
    return p;
}

static dtape_map_shared_entry_t* entry_at(vm_map_t map, uint64_t address) {
    dtape_map_shared_entry_t key = { .address = address };
    return set_find(&map->shared_entries, &key);
}

int main(void) {
    const uint64_t ps = page_size();
    struct dtape_task task = { NULL };
    static dtape_map_t map;
    map.dtape_task = &task;
#ifdef DTAPE_SHARED_ENTRY_SWEEP_MIN
    map.shared_entry_sweep_at = DTAPE_SHARED_ENTRY_SWEEP_MIN;
#endif
    const int memfds_before = open_memfds();

    /* A remap of one page shares that page only, not the rest of XNU's page around it. */
    char* block = reserve(8);
    for (size_t i = 0; i < xnu_page_size() / ps; i++) {
        page_at(block + i * ps);
    }
    char* before = block;
    char* one = block + ps;
    before[0] = 'p';
    one[0] = 'o';
    mach_vm_offset_t one_copy;
    CHECK(remap(&map, &one_copy, ps, (uintptr_t)one) == KERN_SUCCESS);
    CHECK(((char*)one_copy)[0] == 'o');
    dtape_memory_region_info_t info;
    CHECK(hook_region_info(NULL, (uintptr_t)before, &info) && !info.shared && before[0] == 'p');
    CHECK(entry_at(&map, (uintptr_t)one) && entry_at(&map, (uintptr_t)one)->size == ps);

    /* A page that stays shared through all of the churn below. */
    char* kept = page_at(reserve(1));
    kept[0] = 'k';
    mach_vm_offset_t kept_copy;
    CHECK(remap(&map, &kept_copy, ps, (uintptr_t)kept) == KERN_SUCCESS);
    dtape_map_shared_descriptor_t* kept_object = entry_at(&map, (uintptr_t)kept)->descriptor;

    /* 1000 times: share a new page with a remap, then unmap both. Each page and each remap gets an address of its
       own, as in a guest, so only the check of all entries can drop the old ones. The pages are replaced, not unmapped:
       server and task share this process's address space here, and the server's own staging mapping of a remap
       must not be placed at an address the test chose. */
    char* churn = reserve(2000);
    for (int i = 0; i < 1000; i++) {
        char* page = mmap(churn + i * ps, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        CHECK(page == churn + i * ps);
        page[0] = (char)i;
        mach_vm_offset_t copy;
        next_anywhere = (uintptr_t)(churn + (1000 + i) * ps);
        CHECK(remap(&map, &copy, ps, (uintptr_t)page) == KERN_SUCCESS);
        CHECK(copy == (uintptr_t)(churn + (1000 + i) * ps));
        CHECK(((char*)copy)[0] == (char)i);
        CHECK(mmap((void*)copy, ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == (void*)copy);
        CHECK(mmap(page, ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == page);
    }
    printf("after 1000 remaps of unmapped pages: %zu shared entries, %d memfds open\n", map.shared_entries.count, open_memfds() - memfds_before);
    CHECK(map.shared_entries.count <= 64);
    CHECK(open_memfds() - memfds_before <= 64);

    /* The entries of the page that is still mapped are kept, and a new remap of it shares the same object. */
    CHECK(entry_at(&map, (uintptr_t)kept) && entry_at(&map, (uintptr_t)kept)->descriptor == kept_object);
    CHECK(entry_at(&map, kept_copy) && entry_at(&map, kept_copy)->descriptor == kept_object);
    mach_vm_offset_t kept_again;
    CHECK(remap(&map, &kept_again, ps, (uintptr_t)kept) == KERN_SUCCESS);
    ((char*)kept_again)[1] = 'x';
    CHECK(kept[1] == 'x' && ((char*)kept_copy)[1] == 'x');

    /* New memory at an address that was shared and unmapped is shared itself by a remap, not the old object. */
    char* reserved = reserve(2);
    char* fixed = page_at(reserved);
    fixed[0] = 'a';
    mach_vm_offset_t first;
    CHECK(remap(&map, &first, ps, (uintptr_t)fixed) == KERN_SUCCESS);
    munmap((void*)first, ps);
    CHECK(mmap(fixed, ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == fixed);
    fixed[0] = 'b';
    mach_vm_offset_t second;
    CHECK(remap(&map, &second, ps, (uintptr_t)fixed) == KERN_SUCCESS);
    CHECK(((char*)second)[0] == 'b');
    ((char*)second)[1] = 'y';
    CHECK(fixed[1] == 'y');

    /* A remap placed where an unmapped shared entry was replaces that entry. */
    char* old_page = page_at(reserve(1));
    char* new_page = page_at(reserve(1));
    mach_vm_offset_t place, placed;
    next_anywhere = (uintptr_t)reserved + ps;
    CHECK(remap(&map, &place, ps, (uintptr_t)old_page) == KERN_SUCCESS);
    CHECK(place == (uintptr_t)reserved + ps);
    /* Server and task share this process's address space here: the old mapping is replaced, not left as a hole,
       so the server's own staging mapping of the next remap can't be placed there. */
    CHECK(mmap((void*)place, ps, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == (void*)place);
    new_page[0] = 'n';
    next_anywhere = place;
    CHECK(remap(&map, &placed, ps, (uintptr_t)new_page) == KERN_SUCCESS);
    CHECK(placed == place && ((char*)placed)[0] == 'n');
    CHECK(entry_at(&map, placed) && entry_at(&map, placed)->descriptor == entry_at(&map, (uintptr_t)new_page)->descriptor);

    puts("PASS: shared entries of unmapped memory are dropped, and the memory at their addresses is shared anew");
    return 0;
}
C
${CC:-cc} -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -O2 "$work/harness.c" -o "$work/harness"
"$work/harness"
