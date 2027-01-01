#!/usr/bin/env bash
# Build the real VM_FLAGS_* definitions from duct-tape/xnu/osfmk/mach/vm_statistics.h
# and mach_vm_map_external() from duct-tape/src/memory.c on the host, verifying
# VM_FLAGS_TPRO acceptance and alignment-mask overflow/slack handling.
# Usage: tests/vm-map-tpro-and-mask.sh [git revision]
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -ge 1 ]]; then
    vm_stats=$(git -C "$root" show "$1:duct-tape/xnu/osfmk/mach/vm_statistics.h")
    mem_src=$(git -C "$root" show "$1:duct-tape/src/memory.c")
else
    vm_stats=$(cat "$root/duct-tape/xnu/osfmk/mach/vm_statistics.h")
    mem_src=$(cat "$root/duct-tape/src/memory.c")
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat >"$work/harness.c" <<'C'
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d)\n", #c, __LINE__); exit(1); } } while (0)

#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_PROTECTION_FAILURE 2
#define KERN_NO_SPACE 3
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_RESOURCE_SHORTAGE 6
#define KERN_NOT_SUPPORTED 46
#define KERN_INVALID_RIGHT 22
#define KERN_INVALID_OBJECT 20

#define VM_PROT_NONE 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define VM_PROT_ALL 7
#define VM_PROT_IS_MASK 0x40

#define VM_INHERIT_LAST_VALID 2
#define IKOT_NAMED_ENTRY 1
#define LINUX_O_RDONLY O_RDONLY
#define LINUX_O_CLOEXEC O_CLOEXEC

typedef int kern_return_t, vm_prot_t, boolean_t;
typedef unsigned int vm_inherit_t;
typedef uint64_t mach_vm_offset_t, mach_vm_size_t, vm_object_offset_t;
typedef void* ipc_port_t;

typedef enum {
    dtape_memory_flag_none = 0,
    dtape_memory_flag_fixed = 1 << 0,
    dtape_memory_flag_overwrite = 1 << 1,
    dtape_memory_flag_readonly_backing = 1 << 2,
    dtape_memory_flag_private = 1 << 3,
} dtape_memory_flags_t;

typedef struct { int memfd; uint64_t size; bool sealed; } dtape_map_shared_descriptor_t;
typedef struct dtape_map_shared_entry { uint64_t address, size, page_offset; dtape_map_shared_descriptor_t* descriptor; } dtape_map_shared_entry_t;
struct dtape_task { void* context; };
typedef struct dtape_map { struct dtape_task* dtape_task; uint64_t max_offset; } dtape_map_t, *vm_map_t;
#define VM_MAP_NULL ((vm_map_t)0)

typedef struct {
    dtape_map_shared_descriptor_t* dtape_descriptor;
    uint64_t data_offset, offset, size;
    vm_prot_t protection;
} *vm_named_entry_t;

static bool IP_VALID(ipc_port_t p) { return p != NULL; }
static int ip_kotype(ipc_port_t p) { (void)p; return IKOT_NAMED_ENTRY; }
static void* ip_get_kobject(ipc_port_t p) { return p; }
static void named_entry_lock(vm_named_entry_t e) { (void)e; }
static void named_entry_unlock(vm_named_entry_t e) { (void)e; }
static kern_return_t dtape_memory_entry_make_writable(vm_named_entry_t e) { (void)e; return KERN_SUCCESS; }
static void dtape_map_shared_descriptor_retain(dtape_map_shared_descriptor_t* d) { (void)d; }
static void dtape_map_shared_descriptor_release(dtape_map_shared_descriptor_t* d) { (void)d; }
static dtape_map_shared_entry_t* dtape_map_shared_entry_create(uint64_t a, uint64_t s, uint64_t o, dtape_map_shared_descriptor_t* d) {
    (void)a; (void)s; (void)o; (void)d; return NULL;
}
static void dtape_map_insert_shared_entry_locked(vm_map_t m, dtape_map_shared_entry_t* e) { (void)m; (void)e; }
static void dtape_mutex_lock(int* m) { (void)m; }
static void dtape_mutex_unlock(int* m) { (void)m; }
static int dtape_linux_protection(vm_prot_t p) { return p; }

static uintptr_t sim_cursor = 0x100001000ULL;
static uint64_t sim_alloc_calls = 0;
static uint64_t sim_map_file_calls = 0;
static uint64_t sim_free_calls = 0;
static uint64_t sim_write_calls = 0;
static uint64_t sim_net_pages = 0;
static uintptr_t last_reserved_addr = 0;
static uint64_t last_reserved_pages = 0;
static bool sim_fail_next_fixed = false;
static bool map_real_file;
static int real_mapping_fd;

static uintptr_t hook_task_allocate_pages(void* ctx, size_t page_count, int prot, uintptr_t hint, dtape_memory_flags_t flags) {
    (void)ctx; (void)prot; (void)hint;
    const uint64_t ps = (uint64_t)sysconf(_SC_PAGESIZE);
    sim_alloc_calls++;
    if (page_count == 0) {
        return 0;
    }
    if (flags & dtape_memory_flag_fixed) {
        if (sim_fail_next_fixed) {
            sim_fail_next_fixed = false;
            return 0;
        }
        if (flags & dtape_memory_flag_overwrite) {
            return hint;
        }
        sim_net_pages += page_count;
        return hint;
    }
    uintptr_t addr = sim_cursor;
    last_reserved_addr = addr;
    last_reserved_pages = page_count;
    sim_cursor += (uint64_t)page_count * ps + ps;
    sim_net_pages += page_count;
    return addr;
}

static int hook_task_free_pages(void* ctx, uintptr_t address, size_t page_count) {
    (void)ctx; (void)address;
    sim_free_calls++;
    sim_net_pages -= page_count;
    return 0;
}

static uintptr_t hook_task_map_file(void* ctx, int fd, size_t page_count, int prot, uintptr_t hint, size_t page_offset, dtape_memory_flags_t flags) {
    (void)ctx; (void)fd; (void)prot; (void)page_offset;
    const uint64_t ps = (uint64_t)sysconf(_SC_PAGESIZE);
    sim_map_file_calls++;
    if (map_real_file) {
        CHECK(flags == dtape_memory_flag_none);
        real_mapping_fd = fd;
        void* mapping = mmap(NULL, page_count * ps, prot, MAP_SHARED, fd, page_offset * ps);
        return mapping == MAP_FAILED ? 0 : (uintptr_t)mapping;
    }
    if (page_count == 0) {
        return 0;
    }
    if (flags & dtape_memory_flag_fixed) {
        if (sim_fail_next_fixed) {
            sim_fail_next_fixed = false;
            return 0;
        }
        if (flags & dtape_memory_flag_overwrite) {
            return hint;
        }
        sim_net_pages += page_count;
        return hint;
    }
    uintptr_t addr = sim_cursor;
    sim_cursor += (uint64_t)page_count * ps + ps;
    sim_net_pages += page_count;
    return addr;
}

static bool hook_task_write_memory(void* ctx, uintptr_t addr, const void* buf, size_t len) {
    (void)ctx; (void)addr;
    sim_write_calls++;
    CHECK(len >= sizeof(uint32_t) && *(const uint32_t*)buf == 0xdeadbeefU);
    return true;
}

static int hook_task_change_protection(void* ctx, uintptr_t addr, size_t pages, int prot, bool keep_executable) {
    (void)ctx; (void)addr; (void)pages; (void)prot; (void)keep_executable; return 0;
}

static struct {
    uintptr_t (*task_allocate_pages)(void*, size_t, int, uintptr_t, dtape_memory_flags_t);
    int (*task_free_pages)(void*, uintptr_t, size_t);
    uintptr_t (*task_map_file)(void*, int, size_t, int, uintptr_t, size_t, dtape_memory_flags_t);
    bool (*task_write_memory)(void*, uintptr_t, const void*, size_t);
    int (*task_change_protection)(void*, uintptr_t, size_t, int, bool);
} hooks = {
    hook_task_allocate_pages,
    hook_task_free_pages,
    hook_task_map_file,
    hook_task_write_memory,
    hook_task_change_protection,
}, *dtape_hooks = &hooks;
C

# Extract VM_FLAGS_* definitions from vm_statistics.h
awk '
    /^#define VM_FLAGS_FIXED/ { grab = 1 }
    grab { print }
    grab && /^#define VM_FLAGS_SUPERPAGE_SHIFT/ { exit }
' <<<"$vm_stats" >>"$work/harness.c"

# Extract dtape_task_map_pages and mach_vm_map_external from memory.c
for sig in '^static uintptr_t dtape_task_map_pages\\(' '^kern_return_t mach_vm_map_external\\('; do
    body=$(awk -v s="$sig" '
        $0 ~ s { grab = 1 }
        grab { print }
        grab && /^};$/ { exit }
    ' <<<"$mem_src")
    [[ -n $body ]] || { echo "$sig not found" >&2; exit 2; }
    printf '%s\n' "$body" >>"$work/harness.c"
done

cat >>"$work/harness.c" <<'C'

static void reset_sim(uintptr_t cursor) {
    sim_cursor = cursor;
    sim_alloc_calls = 0;
    sim_map_file_calls = 0;
    sim_free_calls = 0;
    sim_write_calls = 0;
    sim_net_pages = 0;
    last_reserved_addr = 0;
    last_reserved_pages = 0;
    sim_fail_next_fixed = false;
}

int main(void) {
    const uint64_t ps = (uint64_t)sysconf(_SC_PAGESIZE);
    struct dtape_task task = { NULL };
    dtape_map_t map = { .dtape_task = &task, .max_offset = 0x00007ffffe000000ULL };

#ifndef VM_FLAGS_TPRO
#error VM_FLAGS_TPRO is not defined
#endif
    CHECK(VM_FLAGS_TPRO == 0x1000);
    CHECK((VM_FLAGS_USER_MAP & VM_FLAGS_TPRO) == VM_FLAGS_TPRO);

    /* 1. VM_FLAGS_TPRO accepted by mach_vm_map_external. */
    reset_sim(0x100000000ULL);
    mach_vm_offset_t addr = 0;
    kern_return_t kr = mach_vm_map_external(&map, &addr, ps * 4, 0,
        VM_FLAGS_ANYWHERE | VM_FLAGS_TPRO, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_SUCCESS);
    CHECK(addr == 0x100000000ULL);
    CHECK(sim_net_pages == 4);

    /* 1b. VM_FLAGS_TPRO needs max protection READ|WRITE and current protection with READ (as XNU's vm_map_enter). */
    const vm_prot_t rw = VM_PROT_READ | VM_PROT_WRITE;
    const struct { vm_prot_t cur, max; kern_return_t expect; } tpro_cases[] = {
        { VM_PROT_READ, VM_PROT_READ, KERN_PROTECTION_FAILURE },
        { rw, VM_PROT_READ, KERN_PROTECTION_FAILURE },
        { VM_PROT_READ, VM_PROT_WRITE, KERN_PROTECTION_FAILURE },
        { VM_PROT_WRITE, rw, KERN_PROTECTION_FAILURE },
        { VM_PROT_NONE, rw, KERN_PROTECTION_FAILURE },
        { VM_PROT_READ, rw, KERN_SUCCESS },
        { rw, rw, KERN_SUCCESS },
        { rw | VM_PROT_EXECUTE, rw | VM_PROT_EXECUTE, KERN_SUCCESS },
    };
    for (size_t i = 0; i < sizeof(tpro_cases) / sizeof(tpro_cases[0]); i++) {
        reset_sim(0x100000000ULL);
        addr = 0;
        kr = mach_vm_map_external(&map, &addr, ps, 0, VM_FLAGS_ANYWHERE | VM_FLAGS_TPRO, NULL, 0, 0,
            tpro_cases[i].cur, tpro_cases[i].max, 1);
        CHECK(kr == tpro_cases[i].expect);
        CHECK(sim_alloc_calls == (kr == KERN_SUCCESS ? 1 : 0));
    }

    /* Without VM_FLAGS_TPRO the same protections are accepted. */
    reset_sim(0x100000000ULL);
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps, 0, VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ, VM_PROT_READ, 1);
    CHECK(kr == KERN_SUCCESS);

    /* 2. Unknown flag bit is still rejected. */
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps, 0,
        VM_FLAGS_ANYWHERE | 0x2000, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_INVALID_ARGUMENT);

    /* 3. 4 GiB alignment mask (0xffffffff) with unaligned reservation trims both sides. */
    reset_sim(0x200000000ULL + ps);
    const uint64_t four_gib = UINT64_C(1) << 32;
    const uint64_t mask_4g = four_gib - 1;
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, four_gib, mask_4g,
        VM_FLAGS_ANYWHERE | VM_FLAGS_TPRO, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_SUCCESS);
    CHECK((addr & mask_4g) == 0);
    CHECK(addr == 0x300000000ULL);
    CHECK(sim_net_pages == four_gib / ps);

    /* 4. Non-(2^k - 1) mask (0x10000) aligns cleanly and frees slack. */
    reset_sim(0x100000000ULL + 0x10000ULL);
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps * 2, 0x10000ULL,
        VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_SUCCESS);
    CHECK((addr & 0x10000ULL) == 0);
    CHECK(sim_net_pages == 2);

    /* 5. Overflow masks must return KERN_NO_SPACE without calling task_allocate_pages. */
    reset_sim(0x100000000ULL);
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps, UINT64_MAX,
        VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_NO_SPACE);
    CHECK(sim_alloc_calls == 0);

    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps, UINT64_C(1) << 63,
        VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_NO_SPACE);
    CHECK(sim_alloc_calls == 0);

    addr = 0;
    kr = mach_vm_map_external(&map, &addr, UINT64_MAX, 0,
        VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_INVALID_ARGUMENT);
    CHECK(sim_alloc_calls == 0);

    addr = 0;
    kr = mach_vm_map_external(&map, &addr, 0x00007ffffd000000ULL, (UINT64_C(1) << 62) - 1,
        VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_NO_SPACE);
    CHECK(sim_alloc_calls == 0);

    /* A size larger than the whole map is rejected even though its alignment slack is small. */
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, 0x00007fffff000000ULL, 0xffffULL,
        VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_NO_SPACE);
    CHECK(sim_alloc_calls == 0);

    /* 6. Already-aligned reservation skips leading slack free and only trims trailing slack. */
    reset_sim(0x200000000ULL);
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps * 2, 0xffffULL,
        VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_SUCCESS);
    CHECK(addr == 0x200000000ULL);
    CHECK(sim_net_pages == 2);
    CHECK(sim_free_calls == 1);

    /* 7. VM_FLAGS_FIXED rejects addresses misaligned against mask with KERN_NO_SPACE. */
    reset_sim(0x100000000ULL);
    addr = 0x100000000ULL + ps;
    kr = mach_vm_map_external(&map, &addr, ps, 0xffffULL,
        VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_NO_SPACE);
    CHECK(sim_alloc_calls == 0);

    addr = 0x100010000ULL;
    kr = mach_vm_map_external(&map, &addr, ps, 0xffffULL,
        VM_FLAGS_FIXED, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_SUCCESS);
    CHECK(addr == 0x100010000ULL);
    CHECK(sim_alloc_calls == 1);
    CHECK(sim_net_pages == 1);

    /* 7b. A fixed address in page 0 is refused without mapping: the hooks return 0 for failure too. */
    const mach_vm_offset_t page_zero[] = { 0, ps / 4, ps - 1 };
    for (size_t i = 0; i < sizeof(page_zero) / sizeof(page_zero[0]); i++) {
        reset_sim(0x100000000ULL);
        addr = page_zero[i];
        kr = mach_vm_map_external(&map, &addr, ps, 0, VM_FLAGS_FIXED | (i ? VM_FLAGS_OVERWRITE : 0), NULL, 0, 0,
            rw, rw, 1);
        CHECK(kr == KERN_INVALID_ADDRESS);
        CHECK(sim_alloc_calls == 0);
        CHECK(addr == page_zero[i]);
    }

    /* 8. Failure of fixed map over aligned reservation releases the whole reservation. */
    reset_sim(0x200000000ULL + ps);
    sim_fail_next_fixed = true;
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps * 2, 0xffffULL,
        VM_FLAGS_ANYWHERE, NULL, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_NO_SPACE);
    CHECK(sim_net_pages == 0);
    CHECK(sim_free_calls == 1);

    /* 9. Named entry with alignment mask (copy == FALSE and copy == TRUE). */
    FILE* tmp = tmpfile();
    CHECK(tmp != NULL);
    uint32_t pattern = 0xdeadbeefU;
    CHECK(fwrite(&pattern, sizeof(pattern), 1, tmp) == 1);
    CHECK(fflush(tmp) == 0);
    CHECK(ftruncate(fileno(tmp), (off_t)(ps * 2)) == 0);
    dtape_map_shared_descriptor_t desc = { .memfd = fileno(tmp), .size = ps * 2 };
    struct {
        dtape_map_shared_descriptor_t* dtape_descriptor;
        uint64_t data_offset, offset, size;
        vm_prot_t protection;
    } named_entry = { &desc, 0, 0, ps * 2, VM_PROT_READ | VM_PROT_WRITE };

    reset_sim(0x200000000ULL + ps);
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps * 2, 0xffffULL,
        VM_FLAGS_ANYWHERE, &named_entry, 0, 0,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_SUCCESS);
    CHECK((addr & 0xffffULL) == 0);
    CHECK(sim_map_file_calls == 1);
    CHECK(sim_net_pages == 2);

    reset_sim(0x200000000ULL + ps);
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps * 2, 0xffffULL,
        VM_FLAGS_ANYWHERE, &named_entry, 0, 1,
        VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, 1);
    CHECK(kr == KERN_SUCCESS);
    CHECK((addr & 0xffffULL) == 0);
    CHECK(sim_map_file_calls == 0);
    CHECK(sim_write_calls == 1);
    CHECK(sim_net_pages == 2);

    /* A read-only memory entry still shares the writer's object but cannot acquire write access. */
    map_real_file = true;
    named_entry.protection = VM_PROT_READ;
    addr = 0;
    kr = mach_vm_map_external(&map, &addr, ps, 0,
        VM_FLAGS_ANYWHERE, &named_entry, 0, 0,
        VM_PROT_IS_MASK | rw, VM_PROT_IS_MASK | rw, 1);
    CHECK(kr == KERN_SUCCESS);
    CHECK(mprotect((void*)(uintptr_t)addr, ps, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    CHECK(fcntl(real_mapping_fd, F_GETFD) == -1 && errno == EBADF);
    CHECK(*(volatile uint32_t*)(uintptr_t)addr == pattern);
    uint32_t updated = 0x12345678U;
    CHECK(pwrite(fileno(tmp), &updated, sizeof(updated), 0) == sizeof(updated));
    CHECK(*(volatile uint32_t*)(uintptr_t)addr == updated);
    CHECK(munmap((void*)(uintptr_t)addr, ps) == 0);
    fclose(tmp);

    puts("PASS: named read-only memory remains a live alias without write upgrades");
    puts("PASS: mach_vm_map_external accepts VM_FLAGS_TPRO and handles alignment masks safely");
    return 0;
}
C

${CC:-cc} -std=gnu11 -Wall -Wextra -Werror -Wno-unused-function -O2 "$work/harness.c" -o "$work/harness"
"$work/harness"
