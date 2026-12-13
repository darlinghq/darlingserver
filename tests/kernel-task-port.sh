#!/usr/bin/env bash
# Copyright (C) 2026 Logan Shire
# Checks that no guest gets the kernel task's port: task_for_pid(0) must fail, and processor_set_tasks must not list
# a task whose pid is 0. Needs an installed Darling and tests/kernel-task-port.c built for Darling.
# Usage: DPREFIX=<prefix> PROGRAM=<the built program, a path inside the prefix> tests/kernel-task-port.sh
set -uo pipefail
prefix=${DPREFIX:-$HOME/.darling}
: "${PROGRAM:?PROGRAM: tests/kernel-task-port.c built for Darling, a path inside the prefix}"
export DPREFIX=$prefix

if ! out=$(timeout 60 darling shell "$PROGRAM" </dev/null 2>&1); then
    echo "FAIL: the program did not finish: $out"
    exit 1
fi
line=$(grep '^task_for_pid0 ' <<<"$out")
if [[ -z $line ]]; then
    echo "FAIL: no result line: $out"
    exit 1
fi
read -r _ tfp _ ps _ count _ kernel <<<"$line"
failed=0
if [[ $tfp == 0 ]]; then
    echo "FAIL: task_for_pid(0) gave the kernel task"
    failed=1
else
    echo "PASS: task_for_pid(0) refused ($tfp)"
fi
if [[ $ps != 0 ]]; then
    echo "SKIP: processor_set_tasks not reached ($ps)"
elif (( kernel > 0 )); then
    echo "FAIL: processor_set_tasks listed the kernel task ($count tasks)"
    failed=1
else
    echo "PASS: processor_set_tasks listed $count tasks, none of pid 0"
fi
if ! timeout 15 darling shell /bin/echo up </dev/null >/dev/null 2>&1; then
    echo "FAIL: the server does not answer afterwards"
    failed=1
fi
exit $failed
