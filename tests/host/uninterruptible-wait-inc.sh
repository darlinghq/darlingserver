#!/bin/sh
# Usage: tests/host/uninterruptible-wait-inc.sh <source-root> <defs.inc> <fns.inc>
# Writes the inputs of tests/host/uninterruptible_wait_test.c: the values from the imported XNU headers, and the real
# functions that begin, interrupt and end a wait, cut out of duct-tape/src/thread.c and duct-tape/src/locks.c.
set -eu
root=$1
xnu=$root/duct-tape/xnu/osfmk/kern
{
	grep -hE '^#define[[:space:]]+(TH_SFLAG_ABORT|TH_SFLAG_ABORTSAFELY|TH_SFLAG_ABORTED_MASK|TH_OPT_INTMASK|TH_WAIT|TH_RUN|TH_UNINT|TH_TERMINATE)[[:space:]]' "$xnu/thread.h"
	grep -hE '^#define[[:space:]]+THREAD_(WAITING|AWAKENED|TIMED_OUT|INTERRUPTED|UNINT|INTERRUPTIBLE|ABORTSAFE)[[:space:]]' "$xnu/kern_types.h"
} > "$2"

# functions in XNU's style, with the name at the start of a line; the return type on the line before is left to us
xnu_function() {
	echo "$3"
	awk -v n="$2(" '!on && index($0, n) == 1 { on = 1 } on { print } on && /^}/ { found = 1; exit } END { exit !found }' "$1" ||
		{ echo "uninterruptible-wait-inc: $2 not found in $1" >&2; exit 1; }
}
thread=$root/duct-tape/src/thread.c
{
	"$(dirname "$0")/extract-static.sh" "$thread" thread_unblock thread_go
	xnu_function "$thread" clear_wait_internal "kern_return_t"
	xnu_function "$thread" thread_timer_expire "void"
	"$(dirname "$0")/extract-static.sh" "$thread" dtape_thread_entering dtape_thread_sigexc_enter dtape_thread_dying \
		thread_block_parameter thread_mark_wait_locked
	xnu_function "$root/duct-tape/src/locks.c" mutex_pause "void"
} > "$3"
