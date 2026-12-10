#!/usr/bin/env bash
# Build the real ipc_kmsg_copyin_ool_descriptor() from duct-tape/xnu/osfmk/ipc/ipc_kmsg.c, with
# vm_map_copyin_common(), vm_map_remove() and vm_deallocate() from duct-tape/src/memory.c, on the
# host and check that a physical-copy region leaves none of its slot of the kernel copy space
# mapped, with the XNU page of arm64 (16 KiB) and of x86_64 (4 KiB).
# Usage: tests/ool-copy-slot.sh [git revision]
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
read_source() {
    if [[ -n $rev ]]; then git -C "$root" show "$rev:$1"; else cat "$root/$1"; fi
}
rev=${1:-}
kmsg=$(read_source duct-tape/xnu/osfmk/ipc/ipc_kmsg.c)
memory=$(read_source duct-tape/src/memory.c)

# ipc_kmsg_copyin_ool_descriptor(), from its name to its closing brace.
descriptor=$(awk '
    /^ipc_kmsg_copyin_ool_descriptor\($/ { grab = 1 }
    grab { print }
    grab && /^}$/ { exit }
' <<<"$kmsg")
[[ -n $descriptor ]] || { echo "ipc_kmsg_copyin_ool_descriptor not found" >&2; exit 2; }
# Each memory.c function from its definition line to its closing "};".
extract() {
    awk -v sig="^kern_return_t $1\\\\(" '
        $0 ~ sig { grab = 1 }
        grab { print }
        grab && /^};$/ { exit }
    ' <<<"$memory"
}
helpers=
for fn in vm_map_copyin_common vm_map_remove vm_deallocate; do
    body=$(extract "$fn")
    [[ -n $body ]] || { echo "$fn not found in duct-tape/src/memory.c" >&2; exit 2; }
    helpers+=$body$'\n'
done
# Darling's kalloc_max_prerounded, which ipc_init() uses for msg_ool_size_small.
prerounded=$(sed -n 's/^vm_size_t kalloc_max_prerounded = \(.*\);$/\1/p' <<<"$memory")
[[ -n $prerounded ]] || { echo "kalloc_max_prerounded initializer not found" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat >"$work/harness.c" <<C
#define KALLOC_MAX_PREROUNDED ($prerounded)
C
cat >>"$work/harness.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d): ", #c, __LINE__); \
    fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); exit(1); } } while (0)
/* Values from duct-tape/xnu/osfmk/mach/kern_return.h, mach/message.h and ipc/ipc_init.c. */
#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define KERN_RESOURCE_SHORTAGE 6
#define MACH_MSG_SUCCESS 0
#define MACH_MSG_VM_KERNEL 0x400
#define MACH_SEND_INVALID_MEMORY 0x1000000c
#define MACH_MSG_PHYSICAL_COPY 0
#define MACH_MSG_VIRTUAL_COPY 1
#define MACH_MSG_OOL_DESCRIPTOR 1
#define VM_MAP_COPY_KERNEL_BUFFER 3
#define TRUE 1
#define FALSE 0
#define NULL_MAP ((vm_map_t)0)
#define __unused __attribute__((unused))
typedef int boolean_t, kern_return_t, mach_msg_return_t, mach_msg_option_t;
typedef unsigned int mach_msg_size_t, mach_msg_copy_options_t, mach_msg_descriptor_type_t;
typedef uint64_t vm_size_t, vm_offset_t, vm_map_size_t, vm_map_offset_t, vm_map_address_t;
typedef uint64_t mach_vm_offset_t, user_addr_t;
typedef struct { uint32_t pad[4]; } mach_msg_descriptor_t;
typedef struct { void *address; mach_msg_size_t size; boolean_t deallocate; mach_msg_copy_options_t copy;
    mach_msg_descriptor_type_t type; } mach_msg_ool_descriptor_t;
typedef struct { uint64_t address; boolean_t deallocate : 8; mach_msg_copy_options_t copy : 8; unsigned pad1 : 8;
    mach_msg_descriptor_type_t type : 8; mach_msg_size_t size; } mach_msg_ool_descriptor64_t;
typedef struct { uint32_t address; mach_msg_size_t size; boolean_t deallocate : 8; mach_msg_copy_options_t copy : 8;
    unsigned pad1 : 8; mach_msg_descriptor_type_t type : 8; } mach_msg_ool_descriptor32_t;
#define CAST_USER_ADDR_T(a) ((user_addr_t)(a))

/* The XNU page: XNU_PAGE_SHIFT is 14 on arm64 (duct-tape's VMAPPLE 16K configuration) and 12 on x86_64. */
#define PAGE_SIZE ((vm_size_t)1 << XNU_PAGE_SHIFT)
#define PAGE_MASK (PAGE_SIZE - 1)
#define round_page(x) (((vm_offset_t)(x) + PAGE_MASK) & ~(vm_offset_t)PAGE_MASK)
#define page_aligned(x) (((x) & PAGE_MASK) == 0)
#define MSG_OOL_SIZE_SMALL_MAX (2 * PAGE_SIZE)
static const vm_size_t msg_ool_size_small =
    KALLOC_MAX_PREROUNDED <= MSG_OOL_SIZE_SMALL_MAX ? KALLOC_MAX_PREROUNDED : MSG_OOL_SIZE_SMALL_MAX;
#define MSG_OOL_SIZE_SMALL msg_ool_size_small

/* duct-tape's map (internal-include/darlingserver/duct-tape/memory.h): page size is the host's. */
struct dtape_task { void *context; };
typedef struct _vm_map { uint32_t dtape_page_shift; struct dtape_task *dtape_task; } *vm_map_t;
#define VM_MAP_PAGE_SHIFT(map) ((map)->dtape_page_shift)
#define VM_MAP_PAGE_MASK(map) (((vm_map_offset_t)1 << VM_MAP_PAGE_SHIFT(map)) - 1)
#define vm_map_round_page(x, pgmask) (((vm_map_offset_t)(x) + (pgmask)) & ~((signed)(pgmask)))
#define vm_map_trunc_page(x, pgmask) ((vm_map_offset_t)(x) & ~((signed)(pgmask)))
static struct _vm_map kernel_map_store, user_map_store;
static vm_map_t kernel_map = &kernel_map_store, ipc_kernel_map = &kernel_map_store;
static vm_map_t ipc_kernel_copy_map = &kernel_map_store; /* kmem_suballoc() in memory.c returns its parent */
struct vm_map_header { int unused; };
typedef void *vm_object_t;
struct vm_map_copy { int type; uint64_t offset; uint64_t size;
    union { struct vm_map_header hdr; vm_object_t object; void *kdata; } c_u; char dtape_copy_data[]; };
typedef struct vm_map_copy *vm_map_copy_t;
#define cpy_kdata c_u.kdata
struct dtape_hooks { int (*task_free_pages)(void *, uintptr_t, size_t); };
static const struct dtape_hooks *dtape_hooks;
#define dtape_byte_count_to_page_count_round_down(n) ((n) >> 12)
typedef struct { bool client_frees_ool; } dtape_thread_t;
static dtape_thread_t *dtape_thread_for_xnu_thread(void *t) { (void)t; return NULL; }
static void *current_thread(void) { return NULL; }

/* The test process's memory stands for the client's and the copy space's. */
static kern_return_t copyinmap(vm_map_t map, vm_map_offset_t from, void *to, vm_size_t length) {
    (void)map; memcpy(to, (void *)from, length); return KERN_SUCCESS;
}
static int copyin(user_addr_t from, char *to, vm_size_t length) { memcpy(to, (void *)from, length); return 0; }
#define vm_map_copyin(map, addr, len, destroy, copy) vm_map_copyin_common(map, addr, len, destroy, FALSE, copy, FALSE)
kern_return_t vm_map_copyin_common(vm_map_t, vm_map_address_t, vm_map_size_t, boolean_t, boolean_t, vm_map_copy_t *, boolean_t);
kern_return_t vm_deallocate(vm_map_t, vm_offset_t, vm_size_t);
kern_return_t vm_map_remove(vm_map_t, vm_map_offset_t, vm_map_offset_t, boolean_t);
C
printf '%s\n' "$helpers" >>"$work/harness.c"
printf 'static mach_msg_descriptor_t *\n%s\n' "$descriptor" >>"$work/harness.c"
cat >>"$work/harness.c" <<'C'

static size_t host_page;

/* The first mapped host page in [start, end), or end. */
static uintptr_t first_mapped(uintptr_t start, uintptr_t end) {
    unsigned char vec;
    for (uintptr_t p = start; p < end; p += host_page) {
        if (mincore((void *)p, host_page, &vec) == 0) {
            return p;
        }
        CHECK(errno == ENOMEM, "mincore: %s", strerror(errno));
    }
    return end;
}

int main(void) {
    host_page = (size_t)sysconf(_SC_PAGESIZE);
    kernel_map_store.dtape_page_shift = (uint32_t)__builtin_ctzl(host_page);
    user_map_store.dtape_page_shift = kernel_map_store.dtape_page_shift;
    if (PAGE_SIZE < host_page) {
        printf("SKIP: XNU page %llu smaller than the host page %zu\n", (unsigned long long)PAGE_SIZE, host_page);
        return 0;
    }
    /* One message with several regions, as ipc_kmsg_copyin_body() lays them out in one allocation. */
    static const vm_size_t lengths[] = { 1, 4095, 4096, 4097, 3 * 4096, 16383, 16384, 20000, 40000 };
    const int count = (int)(sizeof(lengths) / sizeof(lengths[0]));
    vm_size_t space_needed = 0;
    for (int i = 0; i < count; i++) {
        space_needed += round_page(lengths[i]);
    }
    char *space = mmap(NULL, space_needed, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(space != MAP_FAILED, "mmap: %s", strerror(errno));
    vm_offset_t paddr = (vm_offset_t)space;
    for (int i = 0; i < count; i++) {
        vm_size_t length = lengths[i];
        unsigned char *data = malloc(length);
        for (vm_size_t b = 0; b < length; b++) {
            data[b] = (unsigned char)(b * 7 + i);
        }
        mach_msg_ool_descriptor64_t user = { .address = (uintptr_t)data, .deallocate = FALSE,
            .copy = MACH_MSG_PHYSICAL_COPY, .type = MACH_MSG_OOL_DESCRIPTOR, .size = (mach_msg_size_t)length };
        mach_msg_ool_descriptor_t dsc;
        vm_map_copy_t copy = NULL;
        mach_msg_return_t mr = MACH_MSG_SUCCESS;
        vm_offset_t slot = paddr;
        vm_size_t before = space_needed;
        CHECK(ipc_kmsg_copyin_ool_descriptor(&dsc, (mach_msg_descriptor_t *)&user, TRUE, &paddr, &copy,
                  &space_needed, &user_map_store, NULL, &mr) != NULL, "region of %llu bytes refused: 0x%x",
            (unsigned long long)length, mr);
        CHECK(copy != NULL && dsc.address == copy && copy->size == length &&
                  memcmp(copy->cpy_kdata, data, length) == 0, "region of %llu bytes copied wrong",
            (unsigned long long)length);
        CHECK(paddr == slot + round_page(length) && space_needed == before - round_page(length),
            "region of %llu bytes took the wrong slot", (unsigned long long)length);
        uintptr_t left = first_mapped(slot, slot + round_page(length));
        CHECK(left == slot + round_page(length), "region of %llu bytes left %llu of its %llu-byte slot mapped",
            (unsigned long long)length, (unsigned long long)(slot + round_page(length) - left),
            (unsigned long long)round_page(length));
        free(copy);
        free(data);
    }
    CHECK(space_needed == 0, "%llu bytes of copy space unused", (unsigned long long)space_needed);
    printf("PASS: physical-copy regions release their whole slot (XNU page %llu, host page %zu)\n",
        (unsigned long long)PAGE_SIZE, host_page);
    return 0;
}
C
status=0
for shift in 14 12; do
    ${CC:-cc} -std=gnu11 -Wall -Wno-unused-function -Wno-unused-variable -O2 -D__DARLING__ -DXNU_PAGE_SHIFT=$shift \
        "$work/harness.c" -o "$work/harness-$shift"
    "$work/harness-$shift" || status=1
done
exit $status
