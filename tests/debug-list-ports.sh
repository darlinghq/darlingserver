#!/usr/bin/env bash
# Copyright (C) 2026 Logan Shire
# Checks that a long debug list doesn't block darlingserver: a guest process with 5000 ports is listed with
# `dserverdbg lsport`, which must list them all, and the server must answer `dserverdbg ps` afterwards. Needs an
# installed Darling, dserverdbg (-DDSERVER_TOOLS=ON) and tests/debug-list-ports.c built for Darling.
# Usage: DPREFIX=<prefix> MANYPORTS=<the built program, a path inside the prefix> tests/debug-list-ports.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${MANYPORTS:?MANYPORTS: tests/debug-list-ports.c built for Darling, a path inside the prefix}"
dserverdbg=${DSERVERDBG:-dserverdbg}
pidfile=/tmp/debug-list-ports.$$

darling shell "$MANYPORTS" 5000 "$pidfile" 60 </dev/null >/dev/null 2>&1 &
for _ in $(seq 1 60); do
    [[ -s $prefix$pidfile ]] && break
    sleep 1
done
if [[ ! -s $prefix$pidfile ]]; then
    echo "FAIL: the guest program did not start"
    exit 1
fi
read -r pid made < "$prefix$pidfile"
rm -f "$prefix$pidfile"

if ! listed=$(DPREFIX=$prefix timeout 30 "$dserverdbg" lsport "$pid" | grep -c '^port '); then
    echo "FAIL: lsport did not finish in 30 s (the server is blocked)"
    exit 1
fi
if ! DPREFIX=$prefix timeout 15 "$dserverdbg" ps >/dev/null; then
    echo "FAIL: the server does not answer after the listing"
    exit 1
fi
if (( listed < made )); then
    echo "FAIL: $listed ports listed of at least $made"
    exit 1
fi
echo "PASS: $listed ports listed, the server answers"
