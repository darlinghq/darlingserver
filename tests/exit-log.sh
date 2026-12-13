#!/usr/bin/env bash
# Copyright (C) 2026 Lubos Dolezel
# Checks that darlingserver's end leaves a line in <prefix>/private/var/log/dserver.log: a terminating signal is
# logged with its number and sender, a fatal signal with its number and a backtrace. Needs an installed Darling.
# Usage: DPREFIX=<prefix> tests/exit-log.sh   (stops the prefix's container twice; `darling` must be on PATH)
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
log=$prefix/private/var/log/dserver.log
failed=0

server_pid() {
    ps -eo pid=,args= | awk -v p="$prefix" '$2 == "darlingserver" && $3 == p { print $1 }'
}

end_with() {
    local sig=$1 expect=$2
    darling shell /bin/echo up </dev/null >/dev/null 2>&1
    local pid
    pid=$(server_pid)
    if [[ -z $pid ]]; then
        echo "FAIL: no darlingserver for $prefix"
        failed=1
        return
    fi
    local before
    before=$(stat -c %s "$log" 2>/dev/null || echo 0)
    kill "-$sig" "$pid"
    for _ in $(seq 50); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
        echo "FAIL: SIG$sig did not end darlingserver $pid"
        failed=1
        kill -KILL "$pid"
        return
    fi
    local tail
    tail=$(tail -c +"$((before + 1))" "$log")
    if grep -q "$expect" <<<"$tail"; then
        echo "PASS: SIG$sig: $(grep "$expect" <<<"$tail" | head -1)"
    else
        echo "FAIL: SIG$sig left no '$expect' line in $log"
        failed=1
    fi
    if [[ $sig == SEGV ]] && ! grep -q "darlingserver(" <<<"$tail"; then
        echo "FAIL: SIG$sig left no backtrace"
        failed=1
    fi
    darling shutdown >/dev/null 2>&1
}

end_with TERM "terminated by signal 15 (TERM) code 0 from pid $$"
end_with SEGV "fatal signal 11 (SEGV) code 0 from pid $$"
exit $failed
