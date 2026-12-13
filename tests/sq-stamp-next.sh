#!/usr/bin/env bash
# Copyright (C) 2026 Logan Shire
# Builds the real dsq_stamp_next() from sq/mach-sq.c on the host, with the real include/darlingserver/mach-sq.h, and
# checks that it takes one turn whatever the shared counter holds: a task that keeps setting the counter back to
# UINT32_MAX (so that every increment gives 0) must not keep the server in it.
# Usage: tests/sq-stamp-next.sh [git revision]
set -uo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ $# -ge 1 ]]; then
    source=$(git -C "$root" show "$1:sq/mach-sq.c")
else
    source=$(cat "$root/sq/mach-sq.c")
fi
body=$(awk '/^uint32_t dsq_stamp_next\(/ { grab = 1 } grab { print } grab && /^}/ { exit }' <<<"$source")
if [[ -z $body ]]; then
    echo "FAIL: dsq_stamp_next not found"
    exit 2
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat >"$work/harness.c" <<'C'
#include <darlingserver/mach-sq.h>
#include <stdio.h>
#include <stdlib.h>
#define CHECK(c) do { if (!(c)) { printf("FAIL: %s (line %d)\n", #c, __LINE__); exit(1); } } while (0)

// The shared counter's increments, counted; a hostile task sets the counter to UINT32_MAX before each.
static unsigned adds;
static bool hostile;
static uint32_t counted_add(uint32_t* p, uint32_t n) {
    if (++adds > 1000) {
        printf("FAIL: dsq_stamp_next took more than 1000 turns while the task kept the counter at UINT32_MAX\n");
        exit(1);
    }
    if (hostile)
        *p = UINT32_MAX;
    *p += n;
    return *p;
}
#define __atomic_add_fetch(p, n, order) counted_add((p), (n))
C
printf '%s\n' "$body" >>"$work/harness.c"
cat >>"$work/harness.c" <<'C'

int main(void) {
    dsq_q_region_t* q = calloc(1, sizeof(*q));
    CHECK(q != NULL);
    dsq_view_t v = { .s = NULL, .q = q };

    q->stamp = 5;
    CHECK(dsq_stamp_next(&v) == 6);

    // the counter wraps: 0 is never a stamp
    adds = 0;
    q->stamp = UINT32_MAX;
    CHECK(dsq_stamp_next(&v) != 0);

    // a task that sets the counter back every time: one turn, and still not 0
    adds = 0;
    hostile = true;
    CHECK(dsq_stamp_next(&v) != 0);
    CHECK(adds == 1);

    puts("PASS: dsq_stamp_next takes one turn and never gives 0");
    return 0;
}
C
if ! ${CC:-cc} -std=gnu11 -Wall -Wextra -O2 -I"$root/include" "$work/harness.c" -o "$work/harness"; then
    echo "FAIL: the harness did not build"
    exit 2
fi
"$work/harness"
