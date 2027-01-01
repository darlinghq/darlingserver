#!/usr/bin/env bash
# Build the real dtape_thread_load_state_from_user() and dtape_thread_save_state_to_user()
# on the host, under ASan, and check that they copy the task's thread state only when the
# caller's buffers have the task's layout.
# Usage: tests/thread-state-caller-architecture.sh [git revision]
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [[ $# -ge 1 ]]; then
    git -C "$root" show "$1:duct-tape/src/thread.c" >"$work/thread.c"
else
    cp "$root/duct-tape/src/thread.c" "$work/thread.c"
fi
extract=$root/tests/host/extract-static.sh
{
    # Older revisions have no caller architecture parameter; call them the old way.
    if grep -q '^static bool dtape_thread_user_state_matches_task(' "$work/thread.c"; then
        sh "$extract" "$work/thread.c" dtape_thread_user_state_matches_task
        echo '#define STATE_ARGS(arch, t, f) (arch), (t), (f)'
    else
        echo '#define STATE_ARGS(arch, t, f) (t), (f)'
    fi
    if grep -q '^static void dtape_thread_log_unimplemented_state(' "$work/thread.c"; then
        sh "$extract" "$work/thread.c" dtape_thread_log_unimplemented_state
    fi
    if grep -q '^static void dtape_thread_ppc_swap_words(' "$work/thread.c"; then
        sh "$extract" "$work/thread.c" dtape_thread_ppc_swap_words
    fi
    sh "$extract" "$work/thread.c" dtape_thread_load_state_from_user dtape_thread_save_state_to_user
} >"$work/state.inc"

# The x86 guest's saved state on a server that is not x86 is stored through the server's own types and helpers;
# the harness includes them, instead of its own copies, on such a host.
if [[ $# -ge 1 ]]; then git -C "$root" show "$1:duct-tape/internal-include/darlingserver/duct-tape/thread.h" >"$work/thread.h"
else cp "$root/duct-tape/internal-include/darlingserver/duct-tape/thread.h" "$work/thread.h"; fi
# The ppc state types, flavors and storage helpers, where the revision has them. The helpers take a state struct of
# their own, as the server's union needs the x86 types.
ppc=
{
    grep '^typedef .* dtape_ppc_[a-z]*_state_t;$' "$work/thread.h" || true
    awk '/^\/\/ Mach ppc flavors/ { on = 1 } on { print } on && /^};$/ { exit }' "$work/thread.c"
    if grep -q '^static kern_return_t dtape_thread_ppc_state_set(' "$work/thread.c"; then
        ppc=-DHAVE_PPC_STORAGE
        if grep -q 'dtape_ppc_vector_state_t;$' "$work/thread.h"; then
            ppc="$ppc -DHAVE_PPC_VECTORS"
        else
            echo 'typedef struct { uint32_t r[144]; } dtape_ppc_vector_state_t;'
        fi
        echo 'typedef struct { dtape_ppc_thread_state_t ppc_thread_state; dtape_ppc_float_state_t ppc_float_state;'
        echo 'dtape_ppc_vector_state_t ppc_vector_state; bool has_exception_state; dtape_exception_state_t exception_state; } ppc_state_t;'
        sh "$extract" "$work/thread.c" dtape_thread_ppc_state_set dtape_thread_ppc_state_get |
            sed 's/dtape_thread_user_state_t/ppc_state_t/g'
    fi
} >"$work/ppc.inc"
: >"$work/real.inc"
real=
if grep -q '^static kern_return_t dtape_thread_x86_state_set(' "$work/thread.c"; then
    real=-DHAVE_REAL_X86_STORAGE
    {
        awk '/^\/\/ The Mach x86 thread/ { on = 1 } on { print } on && /^} dtape_thread_user_state_t;/ { exit }' "$work/thread.h"
        awk '/^\/\/ Mach x86 flavors/ { on = 1 } on { print } on && /^#endif$/ { exit }' "$work/thread.c"
        sh "$extract" "$work/thread.c" dtape_thread_x86_state_set dtape_thread_x86_state_get
    } >"$work/real.inc"
fi

# The single step bits of a translated arm64 thread, where the revision has them.
grep '^#define DTAPE_ARM_\(MDSCR\|PSTATE\)_SS ' "$work/thread.c" >"$work/step.inc" || true
step=
if grep -q DTAPE_ARM_PSTATE_SS "$work/step.inc"; then step=-DHAVE_ARM_STEP; fi
# Its debug registers, likewise.
if grep -q '^#define DTAPE_ARM_PSTATE_DEBUG ' "$work/thread.c"; then
    step="$step -DHAVE_ARM_DEBUG_REGISTERS"
    grep '^#define DTAPE_ARM_\(PSTATE_DEBUG\|DEBUG_REGISTERS\|DBG_CR_ENABLE\) ' "$work/thread.c" >>"$work/step.inc"
    {
        sh "$extract" "$work/thread.c" dtape_arm_debug_registers_enabled
        cat "$work/state.inc"
    } >"$work/state2.inc"
    mv "$work/state2.inc" "$work/state.inc"
fi

cat >"$work/harness.c" <<'C'
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d)\n", #c, __LINE__); exit(1); } } while (0)

/* Sizes from duct-tape/xnu/osfmk/mach/{i386,arm}/_structs.h; only the sizes matter here. */
typedef struct { uint64_t r[21]; } x86_thread_state64_t;                     /* 168 */
typedef struct { unsigned char b[524]; } x86_float_state64_t;                /* 524 */
typedef struct { uint32_t r[16]; } x86_thread_state32_t;                     /* 64 */
typedef struct { unsigned char b[524]; } x86_float_state32_t;                /* 524 */
typedef struct { uint64_t r[33]; uint32_t cpsr, flags; } arm_thread_state64_t; /* 272 */
typedef struct { __uint128_t v[32]; uint32_t fpsr, fpcr; } arm_neon_state64_t; /* 528 */
_Static_assert(sizeof(x86_thread_state64_t) == 168 && sizeof(arm_thread_state64_t) == 272, "sizes");
_Static_assert(sizeof(x86_float_state64_t) == 524 && sizeof(arm_neon_state64_t) == 528, "sizes");

enum { x86_THREAD_STATE32 = 1, x86_FLOAT_STATE32 = 2, x86_THREAD_STATE64 = 4, x86_FLOAT_STATE64 = 5,
       ARM_THREAD_STATE64 = 6, ARM_NEON_STATE64 = 17 };
#if !(defined(HAVE_REAL_X86_STORAGE) && !defined(__x86_64__) && !defined(__i386__))
typedef x86_thread_state32_t dtape_x86_thread_state32_t;
typedef x86_thread_state64_t dtape_x86_thread_state64_t;
typedef x86_float_state32_t dtape_x86_float_state32_t;
typedef x86_float_state64_t dtape_x86_float_state64_t;
#define DTAPE_X86_THREAD_STATE32 x86_THREAD_STATE32
#define DTAPE_X86_FLOAT_STATE32 x86_FLOAT_STATE32
#define DTAPE_X86_THREAD_STATE64 x86_THREAD_STATE64
#define DTAPE_X86_FLOAT_STATE64 x86_FLOAT_STATE64
#define DTAPE_X86_THREAD_STATE32_COUNT (sizeof(x86_thread_state32_t) / 4)
#define DTAPE_X86_FLOAT_STATE32_COUNT (sizeof(x86_float_state32_t) / 4)
#define DTAPE_X86_THREAD_STATE64_COUNT (sizeof(x86_thread_state64_t) / 4)
#define DTAPE_X86_FLOAT_STATE64_COUNT (sizeof(x86_float_state64_t) / 4)
#endif
#define x86_THREAD_STATE64_COUNT (sizeof(x86_thread_state64_t) / 4)
#define x86_FLOAT_STATE64_COUNT (sizeof(x86_float_state64_t) / 4)
#define x86_THREAD_STATE32_COUNT (sizeof(x86_thread_state32_t) / 4)
#define x86_FLOAT_STATE32_COUNT (sizeof(x86_float_state32_t) / 4)
#define ARM_THREAD_STATE64_COUNT (sizeof(arm_thread_state64_t) / 4)
#define ARM_NEON_STATE64_COUNT (sizeof(arm_neon_state64_t) / 4)
typedef arm_thread_state64_t dtape_arm64_thread_state_t;
typedef arm_neon_state64_t dtape_arm64_float_state_t;
#define DTAPE_ARM_THREAD_STATE64 ARM_THREAD_STATE64
#define DTAPE_ARM_NEON_STATE64 ARM_NEON_STATE64
#define DTAPE_ARM_THREAD_STATE64_COUNT ARM_THREAD_STATE64_COUNT
#define DTAPE_ARM_NEON_STATE64_COUNT ARM_NEON_STATE64_COUNT
#define LINUX_EFAULT 14
#define LINUX_EINVAL 22
#define KERN_SUCCESS 0
#define KERN_INVALID_ARGUMENT 4
#define LIST_ENTRY(t) struct { void *le_next, **le_prev; }
typedef struct { uint64_t fault_address; uint32_t trapno, err; } dtape_exception_state_t;
typedef unsigned int natural_t;
#define LINUX_ENOSYS 38

typedef enum { dserver_rpc_architecture_invalid, dserver_rpc_architecture_i386, dserver_rpc_architecture_x86_64,
               dserver_rpc_architecture_arm32, dserver_rpc_architecture_arm64, dserver_rpc_architecture_ppc } dserver_rpc_architecture_t;
typedef int kern_return_t;
typedef unsigned int mach_msg_type_number_t, *thread_state_t;
typedef void *thread_t;
typedef struct { dserver_rpc_architecture_t architecture; } dtape_task_t;
typedef struct { uint64_t bvr[16], bcr[16], wvr[16], wcr[16], mdscr_el1; } dtape_arm64_debug_state_t;
typedef struct { int xnu_thread; dtape_arm64_debug_state_t arm_debug_state; } dtape_thread_t;
#define thread_lock(thread) ((void)(thread))
#define thread_unlock(thread) ((void)(thread))
#include STEP_INC

static dtape_task_t the_task;
static dtape_task_t *dtape_task_for_thread(dtape_thread_t *thread) { (void)thread; return &the_task; }
static thread_t current_thread(void) { return NULL; }
static int error_logs;
#define dtape_log_error(...) (error_logs++)
#define dtape_log_debug(...) ((void)0)

/* The task's saved state, as thread_set_state() keeps it. */
static unsigned char saved[3][1024];
static int copies;
static int copyin(uintptr_t user, void *kernel, size_t n) { copies++; memcpy(kernel, (const void *)user, n); return 0; }
static int copyout(const void *kernel, uintptr_t user, size_t n) { copies++; memcpy((void *)user, kernel, n); return 0; }
static int saved_index(int flavor) {
    if (the_task.architecture == dserver_rpc_architecture_ppc)
        return flavor == 4 ? 2 : flavor == 2; /* thread 1, float 2, vector 4 */
    return flavor == x86_FLOAT_STATE64 || flavor == x86_FLOAT_STATE32 || flavor == ARM_NEON_STATE64;
}
static kern_return_t thread_set_state(thread_t t, int flavor, thread_state_t s, mach_msg_type_number_t count) {
    (void)t; memcpy(saved[saved_index(flavor)], s, count * 4); return 0;
}
static kern_return_t thread_get_state(thread_t t, int flavor, thread_state_t s, mach_msg_type_number_t *count) {
    (void)t; memcpy(s, saved[saved_index(flavor)], *count * 4); return 0;
}

#include PPC_INC
#if defined(HAVE_REAL_X86_STORAGE) && !defined(__x86_64__) && !defined(__i386__)
#define REAL_X86_STORAGE
#include REAL_INC
#endif
#include STATE_INC

#if defined(__aarch64__)
static const dserver_rpc_architecture_t native = dserver_rpc_architecture_arm64, foreign = dserver_rpc_architecture_x86_64;
static const size_t native_sizes[2] = { sizeof(arm_thread_state64_t), sizeof(arm_neon_state64_t) };
static const size_t foreign_sizes[2] = { sizeof(x86_thread_state64_t), sizeof(x86_float_state64_t) };
#elif defined(__x86_64__)
static const dserver_rpc_architecture_t native = dserver_rpc_architecture_x86_64, foreign = dserver_rpc_architecture_arm64;
static const size_t native_sizes[2] = { sizeof(x86_thread_state64_t), sizeof(x86_float_state64_t) };
static const size_t foreign_sizes[2] = { sizeof(arm_thread_state64_t), sizeof(arm_neon_state64_t) };
#else
#error "host architecture not covered"
#endif

/* Exact-size heap buffers, so ASan reports any access past the caller's buffer. */
static unsigned char *buffer(size_t n, unsigned char fill) {
    unsigned char *b = malloc(n);
    CHECK(b != NULL);
    memset(b, fill, n);
    return b;
}

/* Each case prints its name first, so an ASan report or CHECK failure is attributed to it. */
static void begin(const char *name) { printf("CASE: %s\n", name); fflush(stdout); copies = 0; }

static void round_trip(const char *name, dserver_rpc_architecture_t architecture, const size_t sizes[2]) {
    dtape_thread_t thread = {0};
    unsigned char *t = buffer(sizes[0], 0x11), *f = buffer(sizes[1], 0x22);
    the_task.architecture = architecture;
    begin(name);
    CHECK(dtape_thread_load_state_from_user(&thread, STATE_ARGS(architecture, (uintptr_t)t, (uintptr_t)f)) == 0);
    CHECK(copies == 2 && saved[0][0] == 0x11 && saved[1][0] == 0x22);
    /* A debugger changes the state while the thread waits in the server. */
    memset(saved, 0x5a, sizeof(saved));
    CHECK(dtape_thread_save_state_to_user(&thread, STATE_ARGS(architecture, (uintptr_t)t, (uintptr_t)f)) == 0);
    CHECK(copies == 4);
    CHECK(t[0] == 0x5a && t[sizes[0] - 1] == 0x5a && f[0] == 0x5a && f[sizes[1] - 1] == 0x5a);
    free(t);
    free(f);
}

#if defined(HAVE_ARM_STEP) && defined(__x86_64__)
/* MDSCR_EL1.SS reaches the translation of an arm64 program as PSTATE.SS in the state its handler returns with, and is
   never in the saved registers a debugger reads. */
static void arm_step(void) {
    dtape_thread_t thread = {0};
    arm_thread_state64_t t = { .cpsr = 0x60000000u | 1u << 21 }, saved_state;
    arm_neon_state64_t f = {0};
    the_task.architecture = dserver_rpc_architecture_arm64;
    begin("single step of a translated ARM64 thread");
    CHECK(dtape_thread_load_state_from_user(&thread, STATE_ARGS(dserver_rpc_architecture_arm64, (uintptr_t)&t, (uintptr_t)&f)) == 0);
    memcpy(&saved_state, saved[0], sizeof(saved_state));
    CHECK(saved_state.cpsr == 0x60000000u);
    CHECK(dtape_thread_save_state_to_user(&thread, STATE_ARGS(dserver_rpc_architecture_arm64, (uintptr_t)&t, (uintptr_t)&f)) == 0);
    CHECK(t.cpsr == 0x60000000u);
    thread.arm_debug_state.mdscr_el1 = 1;
    CHECK(dtape_thread_save_state_to_user(&thread, STATE_ARGS(dserver_rpc_architecture_arm64, (uintptr_t)&t, (uintptr_t)&f)) == 0);
    CHECK(t.cpsr == (0x60000000u | 1u << 21));
}
#endif

#if defined(HAVE_ARM_DEBUG_REGISTERS) && defined(__x86_64__)
/* Enabled breakpoint and watchpoint registers follow the vector state, with a bit in the cpsr that says so. A caller
   without them gets nothing behind its vector state (round_trip() has buffers of the exact size). */
static void arm_debug_registers(void) {
    dtape_thread_t thread = {0};
    arm_thread_state64_t t = { .cpsr = 0x60000000u | 1u << 27 }, saved_state;
    struct { arm_neon_state64_t f; uint64_t registers[4][16], end; } f = { .end = 0x33 };
    the_task.architecture = dserver_rpc_architecture_arm64;
    begin("debug registers of a translated ARM64 thread");
    CHECK(dtape_thread_load_state_from_user(&thread, STATE_ARGS(dserver_rpc_architecture_arm64, (uintptr_t)&t, (uintptr_t)&f)) == 0);
    memcpy(&saved_state, saved[0], sizeof(saved_state));
    CHECK(saved_state.cpsr == 0x60000000u);
    thread.arm_debug_state.wvr[15] = 0x4000;
    thread.arm_debug_state.mdscr_el1 = 1;
    CHECK(dtape_thread_save_state_to_user(&thread, STATE_ARGS(dserver_rpc_architecture_arm64, (uintptr_t)&t, (uintptr_t)&f)) == 0);
    CHECK(t.cpsr == (0x60000000u | 1u << 21) && f.registers[2][15] == 0);
    thread.arm_debug_state.wcr[15] = 0x1ff5;
    CHECK(dtape_thread_save_state_to_user(&thread, STATE_ARGS(dserver_rpc_architecture_arm64, (uintptr_t)&t, (uintptr_t)&f)) == 0);
    CHECK(t.cpsr == (0x60000000u | 1u << 21 | 1u << 27));
    CHECK(f.registers[2][15] == 0x4000 && f.registers[3][15] == 0x1ff5 && f.end == 0x33);
}
#endif

static const size_t x86_64_sizes[2] = { sizeof(x86_thread_state64_t), sizeof(x86_float_state64_t) };
static const size_t i386_sizes[2] = { sizeof(x86_thread_state32_t), sizeof(x86_float_state32_t) };

/* A guest of an architecture with no state transfer retries on every signal; the log must not flood. */
static void unsupported_architecture_logs_once(void) {
    dtape_thread_t thread;
    unsigned char *t = buffer(64, 0x66), *f = buffer(64, 0x77);
    the_task.architecture = dserver_rpc_architecture_arm32;
    begin("unsupported architecture logs once");
    error_logs = 0;
    for (int i = 0; i < 1000; i++) {
        CHECK(dtape_thread_load_state_from_user(&thread, STATE_ARGS(dserver_rpc_architecture_arm32, (uintptr_t)t, (uintptr_t)f)) == -LINUX_ENOSYS);
        CHECK(dtape_thread_save_state_to_user(&thread, STATE_ARGS(dserver_rpc_architecture_arm32, (uintptr_t)t, (uintptr_t)f)) == -LINUX_ENOSYS);
    }
    CHECK(error_logs <= 1);
    free(t);
    free(f);
}

#ifdef REAL_X86_STORAGE
/* The saved state of an x86 task on this server, through the server's own types and helpers. */
static void x86_state_storage(void) {
    static const struct { int flavor; dserver_rpc_architecture_t architecture; size_t size; } flavors[] = {
        { 1, dserver_rpc_architecture_i386, 64 }, { 2, dserver_rpc_architecture_i386, 524 },
        { 4, dserver_rpc_architecture_x86_64, 168 }, { 5, dserver_rpc_architecture_x86_64, 524 },
    };
    dtape_thread_user_state_t us;
    begin("x86 guest state is stored and returned per flavor");
    CHECK(DTAPE_X86_THREAD_STATE32 == 1 && DTAPE_X86_FLOAT_STATE32 == 2 && DTAPE_X86_THREAD_STATE64 == 4 && DTAPE_X86_FLOAT_STATE64 == 5);
    CHECK(sizeof(us.x86_thread_state.ts32) == 64 && sizeof(us.x86_thread_state.ts64) == 168);
    CHECK(sizeof(us.x86_float_state.fs32) == 524 && sizeof(us.x86_float_state.fs64) == 524);
    memset(&us, 0, sizeof(us));
    for (size_t i = 0; i < 4; i++) {
        size_t n = flavors[i].size;
        mach_msg_type_number_t count = n / 4, got = count;
        unsigned char *in = buffer(n, 0xa0 + i), *out = buffer(n, 0), *small = buffer(n - 4, 0);
        CHECK(dtape_thread_x86_state_set(&us, flavors[i].architecture, flavors[i].flavor, in, count - 1) == KERN_INVALID_ARGUMENT);
        CHECK(dtape_thread_x86_state_set(&us, flavors[i].architecture, flavors[i].flavor, in, count) == KERN_SUCCESS);
        got = count - 1;
        CHECK(dtape_thread_x86_state_get(&us, flavors[i].architecture, flavors[i].flavor, small, &got) == KERN_INVALID_ARGUMENT);
        got = count + 8;
        CHECK(dtape_thread_x86_state_get(&us, flavors[i].architecture, flavors[i].flavor, out, &got) == KERN_SUCCESS);
        CHECK(got == count && memcmp(in, out, n) == 0);
        /* a flavor of the other width, and an unknown one, are refused */
        CHECK(dtape_thread_x86_state_set(&us, flavors[i].architecture == dserver_rpc_architecture_i386 ? dserver_rpc_architecture_x86_64 : dserver_rpc_architecture_i386, flavors[i].flavor, in, count) == KERN_INVALID_ARGUMENT);
        free(in); free(out); free(small);
    }
    CHECK(dtape_thread_x86_state_set(&us, dserver_rpc_architecture_x86_64, 3, &us, 1000) == KERN_INVALID_ARGUMENT);
}
#endif

static uint32_t ppc_word(size_t i) { return 0x01020304u + (uint32_t)i * 0x04040404u; }
static void put_be32(unsigned char *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

/* A ppc guest's buffers are big-endian; the saved state holds host-order words. */
static void ppc_round_trip(void) {
    static const size_t sizes[3] = { 160, 264, 576 };
    dtape_thread_t thread;
    unsigned char *guest[2], *expected[2];
#ifdef HAVE_PPC_VECTORS
    static const size_t buffer_sizes[2] = { 160, 264 + 576 }; /* the vector state follows the float state */
    const int states = 3, copies_each_way = 3;
#else
    static const size_t buffer_sizes[2] = { 160, 264 };
    const int states = 2, copies_each_way = 2;
#endif
    the_task.architecture = dserver_rpc_architecture_ppc;
    begin("ppc task and caller: host-order words saved, big-endian buffers");
    unsigned char *state[3], *wanted[3];
    for (int b = 0; b < 2; b++) {
        guest[b] = buffer(buffer_sizes[b], 0);
        expected[b] = buffer(buffer_sizes[b], 0);
    }
    for (int s = 0; s < states; s++) {
        state[s] = s == 2 ? guest[1] + 264 : guest[s];
        wanted[s] = s == 2 ? expected[1] + 264 : expected[s];
        for (size_t i = 0; i < sizes[s] / 4; i++) put_be32(state[s] + 4 * i, ppc_word(100 * s + i));
        memcpy(wanted[s], state[s], sizes[s]);
    }
    CHECK(dtape_thread_load_state_from_user(&thread, STATE_ARGS(dserver_rpc_architecture_ppc, (uintptr_t)guest[0], (uintptr_t)guest[1])) == 0);
    CHECK(copies == copies_each_way);
    for (int s = 0; s < states; s++) {
        for (size_t i = 0; i < sizes[s] / 4; i++) {
            uint32_t word;
            memcpy(&word, saved[s] + 4 * i, 4);
            CHECK(word == ppc_word(100 * s + i));
        }
    }
    /* A debugger changes one word of each state while the thread waits in the server. */
    for (int s = 0; s < states; s++) {
        uint32_t changed = 0xa1b2c3d4u;
        memcpy(saved[s] + 8, &changed, 4);
        put_be32(wanted[s] + 8, changed);
    }
    CHECK(dtape_thread_save_state_to_user(&thread, STATE_ARGS(dserver_rpc_architecture_ppc, (uintptr_t)guest[0], (uintptr_t)guest[1])) == 0);
    CHECK(copies == 2 * copies_each_way);
    for (int b = 0; b < 2; b++) {
        CHECK(memcmp(guest[b], expected[b], buffer_sizes[b]) == 0);
        free(guest[b]);
        free(expected[b]);
    }
}

#ifdef HAVE_PPC_STORAGE
static void ppc_state_storage(void) {
    static const struct { int flavor; size_t size; } flavors[] = {
        { 1, 160 }, { 2, 264 },
#ifdef HAVE_PPC_VECTORS
        { 4, 576 },
#endif
    };
    ppc_state_t us;
    begin("ppc guest state is stored and returned per flavor");
    memset(&us, 0, sizeof(us));
    for (size_t i = 0; i < sizeof(flavors) / sizeof(*flavors); i++) {
        size_t n = flavors[i].size;
        mach_msg_type_number_t count = n / 4, got = count - 1;
        unsigned char *in = buffer(n, 0xb0 + i), *out = buffer(n, 0), *small = buffer(n - 4, 0);
        CHECK(dtape_thread_ppc_state_set(&us, flavors[i].flavor, in, count - 1) == KERN_INVALID_ARGUMENT);
        CHECK(dtape_thread_ppc_state_set(&us, flavors[i].flavor, in, count) == KERN_SUCCESS);
        CHECK(dtape_thread_ppc_state_get(&us, flavors[i].flavor, small, &got) == KERN_INVALID_ARGUMENT);
        got = count + 8;
        CHECK(dtape_thread_ppc_state_get(&us, flavors[i].flavor, out, &got) == KERN_SUCCESS);
        CHECK(got == count && memcmp(in, out, n) == 0);
        free(in); free(out); free(small);
    }
    mach_msg_type_number_t got = 1000;
    CHECK(dtape_thread_ppc_state_set(&us, 3, &us, 1000) == KERN_INVALID_ARGUMENT);
    CHECK(dtape_thread_ppc_state_set(&us, 9, &us, 1000) == KERN_INVALID_ARGUMENT);
    CHECK(dtape_thread_ppc_state_get(&us, 9, &us, &got) == KERN_INVALID_ARGUMENT);
#ifdef HAVE_PPC_VECTORS
    /* the exception state (dar, dsisr, exception and padding) is read only: that of a fault, or zeros */
    uint32_t exception[8];
    got = 7;
    CHECK(dtape_thread_ppc_state_get(&us, 3, exception, &got) == KERN_INVALID_ARGUMENT);
    for (int fault = 0; fault < 2; fault++) {
        us.has_exception_state = fault;
        us.exception_state = (dtape_exception_state_t){ 0xfeed0010u, 0x300, 0x42000000u };
        memset(exception, 0xff, sizeof(exception));
        got = 8;
        CHECK(dtape_thread_ppc_state_get(&us, 3, exception, &got) == KERN_SUCCESS && got == 8);
        CHECK(exception[0] == (fault ? 0xfeed0010u : 0) && exception[1] == (fault ? 0x42000000u : 0));
        CHECK(exception[2] == (fault ? 0x300 : 0) && exception[3] == 0 && exception[7] == 0);
    }
#else
    CHECK(dtape_thread_ppc_state_get(&us, 3, &us, &got) == KERN_INVALID_ARGUMENT);
#endif
}
#endif

static void check_untouched(const unsigned char *b, size_t n, unsigned char fill) {
    for (size_t i = 0; i < n; i++) CHECK(b[i] == fill);
}

static void foreign_load(void) {
    dtape_thread_t thread;
    unsigned char *t = buffer(foreign_sizes[0], 0x33), *f = buffer(foreign_sizes[1], 0x44);
    memset(saved, 0x5a, sizeof(saved));
    begin("foreign caller: load reads nothing");
    CHECK(dtape_thread_load_state_from_user(&thread, STATE_ARGS(foreign, (uintptr_t)t, (uintptr_t)f)) == 0);
    CHECK(copies == 0);
    CHECK(saved[0][0] == 0x5a && saved[1][0] == 0x5a);
    free(t);
    free(f);
}

static void foreign_save(void) {
    dtape_thread_t thread;
    unsigned char *t = buffer(foreign_sizes[0], 0x33), *f = buffer(foreign_sizes[1], 0x44);
    memset(saved, 0x5a, sizeof(saved));
    begin("foreign caller: save writes nothing");
    CHECK(dtape_thread_save_state_to_user(&thread, STATE_ARGS(foreign, (uintptr_t)t, (uintptr_t)f)) == 0);
    CHECK(copies == 0);
    check_untouched(t, foreign_sizes[0], 0x33);
    check_untouched(f, foreign_sizes[1], 0x44);
    free(t);
    free(f);
}

int main(void) {
    round_trip("native caller loads and saves", native, native_sizes);
    foreign_load();
    foreign_save();
#if defined(__x86_64__)
    round_trip("ARM64 task and caller on x86-64", foreign, foreign_sizes);
#ifdef HAVE_ARM_STEP
    arm_step();
#endif
#if defined(HAVE_ARM_DEBUG_REGISTERS) && defined(__x86_64__)
    arm_debug_registers();
#endif
#endif
    /* An x86 guest on an arm64 server (FEX): the guest's own layouts, not skipped and not ENOSYS. */
    round_trip("x86_64 task and caller", dserver_rpc_architecture_x86_64, x86_64_sizes);
    round_trip("i386 task and caller", dserver_rpc_architecture_i386, i386_sizes);
#ifdef REAL_X86_STORAGE
    x86_state_storage();
#endif
    ppc_round_trip();
#ifdef HAVE_PPC_STORAGE
    ppc_state_storage();
#endif
    unsupported_architecture_logs_once();
    puts("PASS: state transfers use the matching caller and task architectures");
    return 0;
}
C
${CC:-cc} -std=gnu11 -g -O0 -fsanitize=address,undefined -fno-sanitize-recover=undefined \
    -Wall -Wno-unused-function $real $ppc $step -DSTEP_INC="\"$work/step.inc\"" -DSTATE_INC="\"$work/state.inc\"" -DREAL_INC="\"$work/real.inc\"" -DPPC_INC="\"$work/ppc.inc\"" "$work/harness.c" -o "$work/harness"
"$work/harness"
