#!/usr/bin/env bash
# Copyright (C) 2026 Logan Shire
# Checks thread_terminate on a process's threads: a thread that ends itself doesn't return from the call, another
# thread's termination is refused, and darlingserver goes on. Needs an installed Darling and
# tests/thread-terminate-self.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/thread-terminate-self.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/thread-terminate-self.c built for Darling, a path inside the prefix}"
export DPREFIX=$prefix

out=$(timeout 60 darling shell "$PROGRAM" </dev/null 2>&1)
line=$(grep '^self-returned ' <<<"$out")
if [[ -z $line ]]; then
    echo "FAIL: no result line (the server may have ended): $out"
    exit 1
fi
read -r _ returned _ other <<<"$line"
failed=0
if [[ $returned != 0 ]]; then
    echo "FAIL: thread_terminate of the calling thread returned"
    failed=1
else
    echo "PASS: thread_terminate of the calling thread did not return"
fi
if [[ $other == 0 ]]; then
    echo "FAIL: thread_terminate of another thread answered KERN_SUCCESS but is not supported"
    failed=1
else
    echo "PASS: thread_terminate of another thread refused ($other)"
fi
if ! timeout 15 darling shell /bin/echo up </dev/null >/dev/null 2>&1; then
    echo "FAIL: the server does not answer afterwards"
    failed=1
fi
exit $failed
