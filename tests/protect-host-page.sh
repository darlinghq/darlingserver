#!/usr/bin/env bash
# Build the real mach_vm_protect() from duct-tape/src/memory.c on the host and check that it changes the
# protection of the task's pages it names, not the rest of XNU's (larger) page around them. See
# protect-host-page.md.
# Usage: tests/protect-host-page.sh [git revision]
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
#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d)\n", #c, __LINE__); exit(1); } } while (0)
/* Values from duct-tape/xnu/osfmk/mach/kern_return.h, mach/message.h and mach/vm_prot.h. */
#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define KERN_FAILURE 5
#define MACH_SEND_INVALID_DEST 0x10000003
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4
typedef int kern_return_t, vm_prot_t, boolean_t;
typedef uint64_t mach_vm_offset_t, mach_vm_size_t;
struct dtape_task { void* context; };
typedef struct dtape_map { struct dtape_task* dtape_task; } dtape_map_t, *vm_map_t;
#define VM_MAP_NULL ((vm_map_t)0)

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

/* The task is this process, and the caller is another task (a debugger's call, say). The hook changes this
   process's protection as the task's own thread does for darlingserver. */
static dtape_map_t caller_map;
static vm_map_t current_map(void) { return &caller_map; }
static int hook_calls;
static int task_change_protection(void* context, uintptr_t address, size_t page_count, int protection, bool keep_executable) {
    hook_calls++;
    return mprotect((void*)address, page_count * page_size(), protection) == 0 ? 0 : errno;
}
static struct { int (*task_change_protection)(void*, uintptr_t, size_t, int, bool); } hooks = { task_change_protection };
static typeof(hooks)* dtape_hooks = &hooks;

C
extract mach_vm_protect >>"$work/harness.c"
cat >>"$work/harness.c" <<'C'

/* Which of the n pages at base the task can write: a read(2) into each (EFAULT = not writable). */
static void writable(char* base, int n, char* out) {
    int fds[2];
    CHECK(pipe(fds) == 0);
    for (int i = 0; i < n; i++) {
        CHECK(write(fds[1], "x", 1) == 1);
        ssize_t got = read(fds[0], base + i * page_size() + 64, 1);
        out[i] = got == 1 ? 'w' : 'r';
        if (got != 1) {
            CHECK(errno == EFAULT);
            char c;
            CHECK(read(fds[0], &c, 1) == 1);
        }
    }
    out[n] = 0;
    close(fds[0]);
    close(fds[1]);
}

/* Eight host pages starting at an XNU page boundary, read/write. */
static char* fresh(void) {
    uint64_t ps = page_size(), xps = xnu_page_size();
    char* raw = mmap(NULL, 8 * ps + xps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(raw != MAP_FAILED);
    char* base = (char*)(((uintptr_t)raw + xps - 1) & ~(uintptr_t)(xps - 1));
    memset(base, 1, 8 * ps);
    return base;
}

int main(void) {
    struct dtape_task task = { 0 };
    dtape_map_t map = { &task };
    uint64_t ps = page_size();
    char seen[9];

    /* One host page in the middle of an XNU page. */
    char* base = fresh();
    CHECK(mach_vm_protect(&map, (uintptr_t)base + 5 * ps, ps, false, VM_PROT_READ) == KERN_SUCCESS);
    writable(base, 8, seen);
    if (strcmp(seen, "wwwwwrww") != 0) {
        fprintf(stderr, "FAIL: page 5 of 8 made read-only, pages 0-7 are %s (want wwwwwrww; host page %llu, XNU page %llu)\n",
            seen, (unsigned long long)ps, (unsigned long long)xnu_page_size());
        return 1;
    }

    /* An unaligned range takes the host pages it touches: the end of page 2 and the start of page 3. */
    base = fresh();
    CHECK(mach_vm_protect(&map, (uintptr_t)base + 3 * ps - 8, 16, false, VM_PROT_READ) == KERN_SUCCESS);
    writable(base, 8, seen);
    if (strcmp(seen, "wwrrwwww") != 0) {
        fprintf(stderr, "FAIL: 16 bytes across pages 2 and 3 made read-only, pages 0-7 are %s (want wwrrwwww)\n", seen);
        return 1;
    }

    /* And back: page 5 writable again, the others untouched. */
    base = fresh();
    CHECK(mach_vm_protect(&map, (uintptr_t)base, 8 * ps, false, VM_PROT_READ) == KERN_SUCCESS);
    CHECK(mach_vm_protect(&map, (uintptr_t)base + 5 * ps, ps, false, VM_PROT_READ | VM_PROT_WRITE) == KERN_SUCCESS);
    writable(base, 8, seen);
    if (strcmp(seen, "rrrrrwrr") != 0) {
        fprintf(stderr, "FAIL: page 5 of 8 read-only pages made writable, pages 0-7 are %s (want rrrrrwrr)\n", seen);
        return 1;
    }

    /* A maximum changes nothing. */
    int calls = hook_calls;
    CHECK(mach_vm_protect(&map, (uintptr_t)base, ps, true, VM_PROT_READ) == KERN_SUCCESS);
    CHECK(hook_calls == calls);

    puts("PASS: mach_vm_protect changes the task's pages it names, and only those");
    return 0;
}
C
${CC:-cc} -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -O2 "$work/harness.c" -o "$work/harness"
"$work/harness"
