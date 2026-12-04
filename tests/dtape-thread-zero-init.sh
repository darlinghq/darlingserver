#!/usr/bin/env bash
# Build the real dtape_thread_create() and struct dtape_thread from
# duct-tape/src/thread.c and duct-tape/internal-include/darlingserver/duct-tape/thread.h
# on the host with dirty malloc() memory and verify previously uninitialized
# fields (including pthread_handle and dispatch_qaddr) are zero-initialized.
# Usage: tests/dtape-thread-zero-init.sh [git revision]
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -ge 1 ]]; then
    src_c=$(git -C "$root" show "$1:duct-tape/src/thread.c")
    src_h=$(git -C "$root" show "$1:duct-tape/internal-include/darlingserver/duct-tape/thread.h")
else
    src_c=$(cat "$root/duct-tape/src/thread.c")
    src_h=$(cat "$root/duct-tape/internal-include/darlingserver/duct-tape/thread.h")
fi

struct_body=$(awk '
    /^struct dtape_thread \{/ { grab = 1 }
    grab { print }
    grab && /^\};$/ { exit }
' <<<"$src_h")
[[ -n $struct_body ]] || { echo "struct dtape_thread not found" >&2; exit 2; }

fn_body=$(awk '
    /^dtape_thread_t\* dtape_thread_create\(/ { grab = 1 }
    grab { print }
    grab && /^};?$/ { exit }
' <<<"$src_c")
[[ -n $fn_body ]] || { echo "dtape_thread_create not found" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat >"$work/harness.c" <<'C'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL: %s (line %d)\n", #c, __LINE__); exit(1); } } while (0)

#define TRUE 1
#define FALSE 0
#define THREAD_WAITING 1
#define THREAD_ABORTSAFE 2
#define TH_RUN 4
#define IPC_THREAD_INIT_NONE 0
#define LCK_GRP_NULL NULL
#define LCK_ATTR_NULL NULL
#define relaxed 0
#define LIST_HEAD(n, t) struct n { struct t *lh_first; }
#define LIST_ENTRY(t) struct { struct t *le_next, **le_prev; }
#define LIST_INIT(head) do { (head)->lh_first = NULL; } while (0)
#define LIST_INSERT_HEAD(head, elm, field) do { \
    if (((elm)->field.le_next = (head)->lh_first) != NULL) \
        (head)->lh_first->field.le_prev = &(elm)->field.le_next; \
    (head)->lh_first = (elm); \
    (elm)->field.le_prev = &(head)->lh_first; \
} while (0)

typedef int libsimple_lock_t;
typedef int dtape_mutex_t;
typedef int dtape_condvar_t;
typedef struct { uintptr_t opaque[8]; } dtape_mutex_link_t;
struct dtape_opaque_ksyn_waitq_element { char opaque[64]; };
typedef void *lck_mtx_t;
typedef uint32_t mach_port_seqno_t;
struct kevent_ctx_s { int dummy; };

struct xnu_task_stub {
    int threads;
    int thread_count;
    int active_thread_count;
    void *map;
};
typedef struct dtape_task {
    struct xnu_task_stub xnu_task;
} dtape_task_t;

typedef struct dtape_thread_user_state {
    LIST_ENTRY(dtape_thread_user_state) link;
    uint64_t state[16];
} dtape_thread_user_state_t;

typedef LIST_HEAD(dtape_thread_user_state_head, dtape_thread_user_state) dtape_thread_user_state_head_t;

struct thread {
    int wait_result;
    int options;
    int state;
    int ref_count;
    int mutex;
    struct xnu_task_stub *task;
    uint64_t thread_id;
    void *map;
    int active;
    void *turnstile;
    int wait_timer;
    int task_threads;
};
typedef struct thread *thread_t;

typedef struct dtape_thread dtape_thread_t;
C

printf '%s\n' "$struct_body" >>"$work/harness.c"

cat >>"$work/harness.c" <<'C'
static void libsimple_lock_init(libsimple_lock_t *l) { *l = 0; }
static void dtape_mutex_init(dtape_mutex_t *m) { *m = 0; }
static void dtape_condvar_init(dtape_condvar_t *c) { *c = 0; }
static void os_ref_init_count(int *r, void *g, int c) { (void)g; *r = c; }
static void thread_lock_init(thread_t t) { (void)t; }
static void wake_lock_init(thread_t t) { (void)t; }
static void lck_mtx_init(int *m, void *g, void *a) { (void)m; (void)g; (void)a; }
static void ipc_thread_init(thread_t t, int opts) { (void)t; (void)opts; }
static void task_lock(struct xnu_task_stub *t) { (void)t; }
static void task_unlock(struct xnu_task_stub *t) { (void)t; }
static void task_reference_internal(struct xnu_task_stub *t) { (void)t; }
#define queue_enter(head, elm, type, field) do { (void)(head); (void)(elm); } while (0)
#define os_atomic_inc(p, ord) (++(*(p)))
static void *turnstile_alloc(void) { return NULL; }
static void thread_timer_expire(void *a) { (void)a; }
static void timer_call_setup(int *t, void (*fn)(void *), void *arg) { (void)t; (void)fn; (void)arg; }
static void dtape_psynch_thread_init(dtape_thread_t *t) { (void)t; }

/* Poison malloc() with 0x41 so uninitialized fields fail predictably. */
static inline void *dirty_malloc(size_t sz)
{
    void *p = malloc(sz);
    if (p)
        memset(p, 0x41, sz);
    return p;
}
static inline void *clean_calloc(size_t n, size_t sz)
{
    return calloc(n, sz);
}
#define malloc dirty_malloc
#define calloc clean_calloc

C

printf '%s\n' "$fn_body" >>"$work/harness.c"

cat >>"$work/harness.c" <<'C'
#undef malloc
#undef calloc

static bool is_zeroed(const void *p, size_t len)
{
    const unsigned char *b = p;
    for (size_t i = 0; i < len; i++) {
        if (b[i] != 0)
            return false;
    }
    return true;
}

int main(void)
{
    dtape_task_t task = {0};
    dtape_thread_t *th = dtape_thread_create(&task, 42, (void *)(uintptr_t)0x1234);
    CHECK(th != NULL);
    CHECK(th->pthread_handle == 0);
    CHECK(th->dispatch_qaddr == 0);
    CHECK(is_zeroed(&th->mutex_link, sizeof(th->mutex_link)));
    CHECK(is_zeroed(&th->kevent_ctx, sizeof(th->kevent_ctx)));
    CHECK(th->uu_mtx == NULL);
    CHECK(th->uu_pri == 0);
    CHECK(th->uu_wchan == NULL);
    CHECK(th->uu_continuation == NULL);
    CHECK(th->uu_wmesg == NULL);
    free(th);
    puts("PASS: dtape_thread_create zero-initializes struct dtape_thread");
    return 0;
}
C

${CC:-cc} -std=gnu11 -Wall -Wextra -Wno-unused-parameter -O2 "$work/harness.c" -o "$work/harness"
"$work/harness"
