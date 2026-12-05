#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks when darlingserver's main loop looks for the next call instead of sleeping, through the voluntary context
# switches of its main thread (one per sleep in epoll_wait):
# - calls that come back to back: it keeps looking, so it sleeps for fewer than half of the calls;
# - isolated calls (one every 2 ms, with a usleep in between): it sleeps after each one at once (about two sleeps a
#   round, for the call and for the usleep's own call);
# - with DSERVER_SPIN_US=0 given to the launcher it never looks: about one sleep for every back-to-back call.
# Needs an installed Darling and a guest program that makes the calls: darling-xnu's darling/tests/dserver-rpc-spin.c
# built for the guest (it takes "burst <n>" and "isolated <n>").
# Usage: DPREFIX=<prefix> tests/server-spin.sh <host path of dserver-rpc-spin>
#        (restarts the prefix's container; `darling` must be on PATH)
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
prog=/Volumes/SystemRoot$(realpath "$1")
failed=0

server_pid() {
    ps -eo pid=,args= | awk -v p="$prefix" '$2 == "darlingserver" && $3 == p { print $1 }'
}

sleeps() {
    awk '/^voluntary_ctxt_switches/ { print $2 }' "/proc/$1/status"
}

# check <label> <mode> <n> <awk condition on the sleeps per call, as r>
check() {
    local label=$1 mode=$2 n=$3 cond=$4 pid before after
    pid=$(server_pid)
    if [[ -z $pid ]]; then
        echo "FAIL: no darlingserver for $prefix"
        failed=1
        return
    fi
    before=$(sleeps "$pid")
    darling shell "$prog" "$mode" "$n" </dev/null >/dev/null 2>&1
    after=$(sleeps "$pid")
    if awk -v r="$(( after - before ))" -v n="$n" "BEGIN { r = r / n; exit !($cond) }"; then
        echo "PASS: $label: $(( after - before )) sleeps for $n calls"
    else
        echo "FAIL: $label: $(( after - before )) sleeps for $n calls"
        failed=1
    fi
}

darling shutdown >/dev/null 2>&1
darling shell /bin/echo up </dev/null >/dev/null 2>&1
check "back to back" burst 20000 "r < 0.5"
check "isolated" isolated 1000 "r >= 1.8"
darling shutdown >/dev/null 2>&1

DSERVER_SPIN_US=0 darling shell /bin/echo up </dev/null >/dev/null 2>&1
check "back to back, DSERVER_SPIN_US=0" burst 20000 "r >= 0.9"
darling shutdown >/dev/null 2>&1
exit $failed
