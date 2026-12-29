#!/usr/bin/env bash
# Build the real mach_vm_region_recurse() from duct-tape/src/memory.c on the host, against XNU's submap
# info structures from mach/vm_region.h, and check what each info count gets back. See
# region-recurse-info.md.
# Usage: tests/region-recurse-info.sh [git revision]
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -ge 1 ]]; then
    source=$(git -C "$root" show "$1:duct-tape/src/memory.c")
else
    source=$(cat "$root/duct-tape/src/memory.c")
fi
# The function from its definition line to its closing "};".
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
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d, count %u)\n", #c, __LINE__, asked); exit(1); } } while (0)
/* Values from duct-tape/xnu/osfmk/mach/kern_return.h, mach/vm_prot.h and mach/vm_region.h. */
#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define VM_PROT_NONE 0
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
#define SM_COW 1
#define SM_PRIVATE 2
#define SM_SHARED 4
typedef int kern_return_t, vm_prot_t, boolean_t, vm_behavior_t;
typedef unsigned int natural_t, vm_inherit_t, mach_msg_type_number_t;
typedef uint32_t vm32_object_id_t;
typedef unsigned long long memory_object_offset_t, vm_object_id_t;
typedef uint64_t mach_vm_address_t, mach_vm_size_t;
typedef int* vm_region_recurse_info_t;
#pragma pack(push, 4)
C
awk '/^struct vm_region_submap_info_64 \{/ { grab = 1 } /^struct mach_vm_read_entry \{/ { exit } grab' \
    "$root/duct-tape/xnu/osfmk/mach/vm_region.h" >>"$work/harness.c"
cat >>"$work/harness.c" <<'C'
#pragma pack(pop)
/* duct-tape/include/darlingserver/duct-tape/types.h */
typedef enum { dtape_memory_protection_read = 1 << 0, dtape_memory_protection_write = 1 << 1, dtape_memory_protection_execute = 1 << 2 } dtape_memory_protection_t;
typedef struct { uintptr_t start_address; uint64_t page_count, map_offset, device, inode; dtape_memory_protection_t protection; bool shared; } dtape_memory_region_info_t;
struct dtape_task { void* context; };
typedef struct dtape_map { struct dtape_task* dtape_task; } dtape_map_t, *vm_map_t;
#define VM_MAP_NULL ((vm_map_t)0)
#define dtape_stub_safe(...) ((void)0)

/* one region, at 16 pages, of 3 pages */
static dtape_memory_region_info_t region;
static bool region_at_or_above(vm_map_t map, uint64_t address, dtape_memory_region_info_t* info) {
    *info = region;
    return address < region.start_address + region.page_count * sysconf(_SC_PAGESIZE);
}
static bool residency_known;
static bool residency(void* context, uintptr_t address, uint64_t* private_pages, uint64_t* shared_pages) {
    *private_pages = 2;
    *shared_pages = 1;
    return residency_known && address == region.start_address;
}
static struct { bool (*task_get_region_residency)(void*, uintptr_t, uint64_t*, uint64_t*); } hooks = { residency };
static typeof(hooks)* dtape_hooks = &hooks;

C
extract dtape_prot_from_region >>"$work/harness.c"
extract mach_vm_region_recurse >>"$work/harness.c"
cat >>"$work/harness.c" <<'C'

static unsigned asked;
static struct dtape_task task;
static dtape_map_t map = { &task };
static union { int words[32]; vm_region_submap_info_data_64_t full; vm_region_submap_short_info_data_64_t brief; } buffer;

static kern_return_t call(unsigned count, mach_vm_address_t* address, mach_vm_size_t* size, uint32_t* depth, unsigned* returned) {
    asked = count;
    memset(&buffer, 0xa5, sizeof(buffer));
    *address = 0x1000;
    *size = 7;
    *depth = 9;
    *returned = count;
    return mach_vm_region_recurse(&map, address, size, depth, buffer.words, returned);
}

int main(void) {
    const uint64_t ps = sysconf(_SC_PAGESIZE);
    const unsigned brief = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
    const unsigned v0 = VM_REGION_SUBMAP_INFO_V0_COUNT_64;
    const unsigned v1 = VM_REGION_SUBMAP_INFO_V1_COUNT_64;
    const unsigned v2 = VM_REGION_SUBMAP_INFO_V2_COUNT_64;
    mach_vm_address_t address;
    mach_vm_size_t size;
    uint32_t depth;
    unsigned returned;

    asked = 0;
    CHECK(brief == 12 && v0 == 16 && v1 == 17 && v2 == 19);
    region = (dtape_memory_region_info_t){ .start_address = 16 * ps, .page_count = 3, .map_offset = 0x123456000ull,
        .protection = dtape_memory_protection_read | dtape_memory_protection_execute };

    const struct { unsigned count, expected; } cases[] = {
        { brief, brief }, { brief + 1, brief }, { v0 - 1, brief }, { v0, v0 }, { v1, v1 },
        { v1 + 1, v1 }, { v2, v2 }, { v2 + 1, v2 }, { 32, v2 },
    };
    const int r = dtape_memory_protection_read, w = dtape_memory_protection_write, x = dtape_memory_protection_execute;
    const struct { bool shared; uint64_t inode; int protection, prot; unsigned share_mode, external, refs, dirtied; } kinds[] = {
        { false, 0, r | x, VM_PROT_READ | VM_PROT_EXECUTE, SM_PRIVATE, 0, 1, 3 },
        { false, 0, r | w, VM_PROT_READ | VM_PROT_WRITE, SM_PRIVATE, 0, 1, 3 },
        { false, 42, r | w, VM_PROT_READ | VM_PROT_WRITE, SM_COW, 1, 2, 0 },
        { true, 42, r | w, VM_PROT_READ | VM_PROT_WRITE, SM_SHARED, 0, 2, 0 },
        { true, 0, r, VM_PROT_READ, SM_SHARED, 0, 2, 3 },
    };
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        for (unsigned kind = 0; kind < sizeof(kinds) / sizeof(*kinds); kind++) {
            region.shared = kinds[kind].shared;
            region.inode = kinds[kind].inode;
            region.protection = kinds[kind].protection;
            residency_known = true;
            CHECK(call(cases[i].count, &address, &size, &depth, &returned) == KERN_SUCCESS);
            CHECK(returned == cases[i].expected);
            CHECK(address == 16 * ps && size == 3 * ps && depth == 0);
            /* only the words of the returned form are written */
            for (unsigned w = returned; w < 32; w++)
                CHECK((unsigned)buffer.words[w] == 0xa5a5a5a5u);
            /* the same in both forms */
            CHECK(buffer.full.protection == kinds[kind].prot);
            CHECK(buffer.full.max_protection == 7 && buffer.full.inheritance == 0);
            CHECK(buffer.full.offset == 0x123456000ull && buffer.full.user_tag == 0);
            if (returned == brief) {
                CHECK(buffer.brief.share_mode == kinds[kind].share_mode);
                CHECK(buffer.brief.external_pager == kinds[kind].external);
                CHECK(buffer.brief.ref_count == kinds[kind].refs);
                CHECK(buffer.brief.is_submap == 0 && buffer.brief.behavior == 0);
                CHECK(buffer.brief.object_id == 0 && buffer.brief.user_wired_count == 0);
            } else {
                CHECK(buffer.full.share_mode == kinds[kind].share_mode);
                CHECK(buffer.full.external_pager == kinds[kind].external);
                CHECK(buffer.full.ref_count == kinds[kind].refs);
                CHECK(buffer.full.pages_resident == 3);
                CHECK(buffer.full.pages_dirtied == kinds[kind].dirtied);
                CHECK(buffer.full.is_submap == 0 && buffer.full.object_id == 0);
                if (returned >= v1)
                    CHECK(buffer.full.pages_reusable == 0);
                if (returned >= v2)
                    CHECK(buffer.full.object_id_full == 0);
            }
        }
    }

    residency_known = false;
    CHECK(call(v2, &address, &size, &depth, &returned) == KERN_SUCCESS);
    CHECK(buffer.full.pages_resident == 0 && buffer.full.pages_dirtied == 0);

    asked = v2;
    returned = v2;
    CHECK(mach_vm_region_recurse(VM_MAP_NULL, &address, &size, &depth, buffer.words, &returned) == KERN_INVALID_ARGUMENT);

    /* too small for any form: nothing is written */
    for (unsigned count = 0; count < brief; count += brief - 1) {
        CHECK(call(count, &address, &size, &depth, &returned) == KERN_INVALID_ARGUMENT);
        CHECK(returned == count && address == 0x1000 && size == 7 && depth == 9);
        CHECK((unsigned)buffer.words[0] == 0xa5a5a5a5u);
    }

    region.page_count = 0;
    region.start_address = 0;
    CHECK(call(v2, &address, &size, &depth, &returned) == KERN_INVALID_ADDRESS);
    CHECK(returned == v2 && depth == 0);

    puts("PASS: mach_vm_region_recurse fills the form the info count asks for");
    return 0;
}
C
${CC:-cc} -std=gnu11 -Wall -Wextra -Wno-unused-parameter -O2 "$work/harness.c" -o "$work/harness"
"$work/harness"
