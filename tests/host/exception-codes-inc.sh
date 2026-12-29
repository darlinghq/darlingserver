#!/bin/bash
# Usage: tests/host/exception-codes-inc.sh <source-root> <out.inc> [<processor the test is built for>]
#
# Writes the input of tests/host/exception_codes_test.c: the Mach and BSD constants taken from the imported
# XNU headers, the LINUX_* constants of duct-tape/src/thread.c, and the real dtape_thread_process_signal()
# and its signal_exception() and ux_exception() cut out of duct-tape/src/thread.c, the signal stop functions of
# duct-tape/src/task.c, with dtape_thread_arm_hw_breakpoints(); on x86 also
# its debug register code (the DR6_/DR7_ constants, dtape_debug_state_validate(), debug_state_slots(),
# dtape_thread_set_debug_state() and debug_trap_set_dr6()); the DTAPE_ARM_ constants dtape_thread_arm_debug_hit_codes()
# and dtape_thread_set_arm_debug_state64(); on arm64 dtape_arm_debug_state_to_slots() and the single step functions.
set -eu
root=$1
out=$2
processor=${3:-$(uname -m)}
xnu=$root/duct-tape/xnu
src=$root/duct-tape/src/thread.c

# prints the lines of <file> from the first one matching <start> to the next one matching <end>
cut_out() {
	awk -v s="$2" -v e="$3" '
		!on && $0 ~ s { on = 1 }
		on { print }
		on && $0 ~ e { found = 1; exit }
		END { exit found ? 0 : 1 }
	' "$1" || { echo "exception-codes-inc: $2 not found in $1" >&2; exit 1; }
}

{
	grep -hE '^#define[[:space:]]+(KERN_SUCCESS|KERN_INVALID_ADDRESS|KERN_PROTECTION_FAILURE|KERN_MEMORY_ERROR|KERN_INVALID_ARGUMENT|KERN_FAILURE|KERN_NO_SPACE|KERN_NOT_SUPPORTED|KERN_TERMINATED)[[:space:]]' "$xnu/osfmk/mach/kern_return.h"
	grep -hE '^#define[[:space:]]+EXC_(BAD_ACCESS|BAD_INSTRUCTION|ARITHMETIC|SOFTWARE|BREAKPOINT|SOFT_SIGNAL)[[:space:]]' "$xnu/osfmk/mach/exception_types.h"
	grep -hE '^#define[[:space:]]+EXC_UNIX_[A-Z_]+[[:space:]]' "$xnu/bsd/sys/ux_exception.h"
	grep -hE '^#define[[:space:]]+SIG(ILL|TRAP|ABRT|FPE|KILL|BUS|SEGV|SYS|PIPE|STOP|USR1|USR2)[[:space:]]' "$xnu/bsd/sys/signal.h"
	grep -hE '^#define[[:space:]]+(EXCEPTION_CODE_MAX|EXC_ARM_(DA_ALIGN|DA_DEBUG|UNDEFINED|BREAKPOINT))[[:space:]]' "$xnu/osfmk/mach/arm/exception.h"
	grep -hE '^#define[[:space:]]+EXC_I386_(ALIGNFLT|INVOP|BPT|SGL)[[:space:]]' "$xnu/osfmk/mach/i386/exception.h"
	grep -hE '^#define[[:space:]]+LINUX_[A-Z0-9_]+[[:space:]]' "$src"
	echo
	cut_out "$src" '^static kern_return_t dtape_thread_arm_hw_breakpoints[(]' '^};?$'
	echo
	grep -hE '^#define[[:space:]]+DTAPE_ARM_' "$src"
	echo
	cut_out "$src" '^static bool dtape_thread_arm_debug_hit_codes[(]' '^};?$'
	echo
	if [ "$processor" = aarch64 ] || [ "$processor" = arm64 ]; then
		cut_out "$src" '^static kern_return_t dtape_arm_debug_state_to_slots[(]' '^};?$'
		echo
		for f in 'bool dtape_thread_arm_step_hit' 'kern_return_t dtape_thread_arm_debug_slots' 'void dtape_thread_arm_step'; do
			cut_out "$src" "^static $f[(]" '^};?$'
			echo
		done
	else
		cut_out "$src" '^static bool dtape_arm_debug_registers_enabled[(]' '^};?$'
		echo
		grep -hE '^#define[[:space:]]+VM_MAX_PAGE_ADDRESS[[:space:]]' "$xnu/osfmk/mach/i386/vm_param.h"
		grep -hE '^#define[[:space:]]+DR[67]_[A-Z0-9_]+' "$src"
		echo
		cut_out "$src" '^bool dtape_debug_state_validate[(]' '^};?$'
		echo
		cut_out "$src" '^static void debug_state_slots[(]' '^};?$'
		echo
		cut_out "$src" '^kern_return_t dtape_thread_set_debug_state[(]' '^};?$'
		echo
		cut_out "$src" '^static void debug_trap_set_dr6[(]' '^};?$'
		echo
	fi
	cut_out "$src" '^static kern_return_t dtape_thread_set_arm_debug_state64[(]' '^};?$'
	echo
	for f in 'void dtape_task_set_sigexc_enabled' 'void dtape_task_sigexc_stop_begin' 'void dtape_task_sigexc_stop_end' 'bool dtape_task_take_sigexc_stop'; do
		cut_out "$root/duct-tape/src/task.c" "^$f[(]" '^};?$'
		echo
	done
	cut_out "$src" '^static void signal_exception[(]' '^};?$'
	echo
	cut_out "$src" '^void dtape_thread_process_signal[(]' '^};?$'
	echo
	echo int
	cut_out "$src" '^ux_exception[(]' '^}$'
} > "$out"
