#!/usr/bin/env python3

import hashlib
import os
import sys
from collections import OrderedDict
import textwrap
from datetime import datetime

XNU_TRAP_CALL          = 1 << 0
XNU_TRAP_NOPREFIX      = 1 << 1
XNU_TRAP_NOSUFFIX      = 1 << 2
XNU_TRAP_NOSUFFIX_ARGS = 1 << 3
XNU_TRAP_BSD           = 1 << 4
XNU_TRAP_NO_DTAPE_DEF  = 1 << 5
XNU_BSD_TRAP_CALL      = XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX | XNU_TRAP_NOSUFFIX_ARGS | XNU_TRAP_BSD
UNMANAGED_CALL         = 1 << 6
ALLOW_INTERRUPTIONS    = 1 << 7
PUSH_UNKNOWN_REPLIES   = 1 << 8

# NOTE: in Python 3.7+, we can rely on dictionaries having their items in insertion order.
#       unfortunately, we can't expect everyone building Darling to have Python 3.7+ installed.
calls = [
	#
	# FORMAT:
	# tuple with either 3 or 4 members:
	#   1. call name: the name of the remote procedure
	#   2. call parameters: the set of parameters callers are expected to provide arguments for.
	#   3. return parameters: the set of parameters the procedure is expected to return values for.
	#   4. flags: an optional set of flags that modify how this call is processed and wrapped.
	# if the set of flags (4) is omitted, it defaults to 0.
	#
	# PARAMETERS:
	# each parameter (both for calls and returns) is a tuple with either 2 or 3 members:
	#   1. parameter name: the name of the parameter (duh)
	#   2. public type: the type used in the public RPC wrappers
	#   3. (optional) private type: the type used internally for serialization and for the server implementation.
	# if the private type (3) is omitted, it is the same as the public type.
	#
	# TYPES:
	# the types that can be used are normal C types. however, to be more architecture-agnostic,
	# it is recommended to use `stdint.h` types whenever possible (e.g. `int32_t` instead of `int`,
	# `uint64_t` instead of `unsigned long`, etc.).
	#
	# it is VERY IMPORTANT that pointer types ALWAYS have a distinct, fixed-size integral private type
	# that is wide enough to accommodate pointers for all architectures. a good choice is `uint64_t`;
	# NOT `uintptr_t`, as its size varies according to the architecture.
	#
	# SPECIAL TYPES:
	# one special type that is supported is `@fd`. this type indicates that the parameter specifies a file descriptor.
	# it will be treated as an `int` type-wise, but the RPC wrappers will perform some additional work on it
	# to serialize it across the connection. this works bi-directionally (i.e. both the client and server can send and receive FDs).
	# the resulting descriptor received on the other end (in either client or server) will behave like a `dup()`ed descriptor.
	#
	# FLAGS:
	#   XNU_TRAP_CALL
	#     this indicates that the given call is actually an XNU trap. this enables more advanced wrappers to be generated for that call
	#     and avoid unnecessary boilerplate code on the server side.
	#   XNU_TRAP_NOPREFIX
	#     this indicates that the XNU trap does not use the `_kernelrpc_` prefix on the server side.
	#     this affects both the function and argument structure names.
	#   XNU_TRAP_NOSUFFIX
	#     this indicates that the XNU trap does not use the `_trap` suffix on the server side.
	#     this affects both the function and argument structure names.
	#   XNU_TRAP_NOSUFFIX_ARGS
	#     this indicates the arguments structure for this call on the server side does not use the `_trap` suffix.
	#     this does not affect the name of the function on the server side.
	#   XNU_TRAP_BSD
	#     this indicates the XNU trap is for a BSD syscall. BSD syscalls have 2 return codes: one for failure and one for success.
	#     this flag informs the RPC wrapper generator about this so it can handle it appropriately.
	#   XNU_TRAP_NO_DTAPE_DEF
	#     by default, the RPC wrapper generator code will generate duct-tape wrappers for XNU traps that automatically call the
	#     XNU handler function for the trap. this flag tells it not to do that; this means you must define the duct-tape handler yourself.
	#   UNMANAGED_CALL
	#     this indicates that the given call may be called from an unmanaged process; that is, a process that the server does not manage or
	#     have direct access to (e.g. it cannot access its memory). this is mainly useful for calls that inspect the state of the container.
	#   ALLOW_INTERRUPTIONS
	#     by default, calls are performed atomically with signals disabled on the calling thread; this way, the call is either fully performed
	#     or fully unperformed. this flag indicates that the call should be allowed to be interrupted by signals. most calls should be performed
	#     without interruptions, but calls that may wait (usually for long periods of time) should be performed with interruptions allowed.
	#
	#     do note that this means callers may see the value of `dserver_rpc_hooks_get_interrupt_status()` on return and must handle it appropriately.
	#     this status is only returned when the RPC send operation is interrupted; when the RPC receive operation is interrupted, it is simply retried.
	#     thus, even when interruptions are allowed, callers should still see a consistent RPC state.
	#   PUSH_UNKNOWN_REPLIES
	#     the vast majority of calls should fail (spectacularly) when they receive an unexpected/unknown reply from the server.
	#     99% of the time, this is indicative of a critical RPC error. some calls (currently only one: interrupt_enter), however, need to gracefully handle
	#     mixed up replies because of race conditions.
	#
	#     for example, when a signal is received, interrupt_enter is called. sometimes, signals arrive while we're waiting for a reply from the server
	#     for another call. when the server receives interrupt_enter, it interrupts the current call and any reply it generates is deferred to be delivered
	#     once the server receives interrupt_exit. however, there is still a race condition here: if the server already had the reply to the interrupted
	#     call queued for delivery when the signal was received, the client will send interrupt_enter and immediately receive the reply to the interrupted
	#     call. without handling this gracefully (by saving the reply for later), RPC communication becomes desynchronized and the program crashes.
	#
	#     note that this flag should only be used in very special circumstances (interrupt_enter currently being the only such one).
	#     not only can it mask legitimate RPC communication errors, but it also requires significantly more stack space to handle such calls,
	#     as the wrapper must create a buffer large enough to store any possible reply (including any potential descriptors).
	#
	#     the way this works is that calls with this flag allocate enough space in the reply buffer to hold all possible replies;
	#     if they receive an unexpected reply, they push it back to the server. the server then holds on to the reply
	#     and re-sends it when appropriate (e.g. for interrupt_enter, that's after interrupt_exit is called).
	#
	# TODO: we should probably add a class for these calls (so it's more readable).
	#       we could even create a DSL (à-la-MIG), but that's probably overkill since
	#       we only use our RPC for darlingserver calls.
	#

	('checkin', [
		('is_fork', 'bool'),
		('parent_pid', 'int32_t'),
		('stack_hint', 'void*', 'uint64_t'),
		('lifetime_listener_pipe', '@fd')
	], []),

	('checkout', [
		('exec_listener_pipe', '@fd'),
		('executing_macho', 'bool'),
	], []),

	('vchroot_path', [
		('buffer', 'char*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	('kprintf', [
		('string', 'const char*', 'uint64_t'),
		('string_length', 'uint64_t'),
	], []),

	('started_suspended', [], [
		('suspended', 'bool'),
	]),

	# whether the process (0: the caller) stopped itself because it was started suspended and has not been resumed yet
	('stopped_at_start', [
		('target', 'int32_t'),
	], [
		('stopped', 'bool'),
	]),

	('get_tracer', [], [
		('tracer', 'int32_t'),
	]),

	# uids and gids travel as their 32-bit patterns; -1 as `new_uid` or `new_gid` means "unchanged"
	('uidgid', [
		('new_uid', 'int32_t'),
		('new_gid', 'int32_t'),
	], [
		('old_uid', 'int32_t'),
		('old_gid', 'int32_t'),
	]),

	('set_thread_handles', [
		('pthread_handle', 'uint64_t'),
		('dispatch_qaddr', 'uint64_t'),
		('cancel_marked_addr', 'uint64_t'),
	], []),

	('vchroot', [
		('directory_fd', '@fd'),
	], []),

	('mldr_path', [
		('buffer', 'char*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	('fork_wait_for_child', [], [], ALLOW_INTERRUPTIONS),

	('sigprocess', [
		('bsd_signal_number', 'int32_t'),
		('linux_signal_number', 'int32_t'),
		('sender_pid', 'int32_t'),
		('code', 'int32_t'),
		('signal_address', 'void*', 'uint64_t'),

		# these are in/out pointers
		('thread_state', 'void*', 'uint64_t'),
		('float_state', 'void*', 'uint64_t'),

		# the hardware exception state of the signal frame (x86: trap number, error code and cr2), which
		# thread_get_state() reports.
		('exception_fault_address', 'uint64_t'),
		('exception_trapno', 'uint32_t'),
		('exception_err', 'uint32_t'),
		('has_exception_state', 'bool'),
	], [
		('new_bsd_signal_number', 'int32_t'),
	]),

	('task_is_64_bit', [
		('id', 'int32_t'),
	], [
		('is_64_bit', 'bool'),
	]),

	# `transparent` is true for the signals of Darling's own machinery (a thread suspension, a server-to-client call),
	# which the application doesn't see; see dtape_thread_sigexc_enter()
	('interrupt_enter', [
		('transparent', 'bool'),
	], [], PUSH_UNKNOWN_REPLIES),

	('interrupt_exit', [], []),

	('console_open', [], [
		('console', '@fd'),
	]),

	('set_dyld_info', [
		('address', 'uint64_t'),
		('length', 'uint64_t'),
	], []),

	('stop_after_exec', [], []),

	('set_tracer', [
		('target', 'int32_t'),
		('tracer', 'int32_t'),
	], []),

	('tid_for_thread', [
		('thread', 'uint32_t'),
	], [
		('tid', 'int32_t'),
	]),

	('ptrace_sigexc', [
		('target', 'int32_t'),
		('enabled', 'bool'),
	], []),

	('ptrace_thupdate', [
		('target', 'int32_t'),
		('signum', 'int32_t'),
	], []),

	('thread_suspended', [
		# these are in/out pointers
		('thread_state', 'void*', 'uint64_t'),
		('float_state', 'void*', 'uint64_t'),
	], []),

	('s2c_perform', [], []),

	('set_executable_path', [
		('buffer', 'const char*', 'uint64_t'),
		('buffer_size', 'uint64_t')
	], []),

	('file_ref_register', [
		('device', 'uint64_t'),
		('inode', 'uint64_t'),
		('path', 'const char*', 'uint64_t'),
		('path_length', 'uint64_t'),
	], []),

	('file_ref_path', [
		('device', 'uint64_t'),
		('inode', 'uint64_t'),
		('buffer', 'char*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	('get_executable_path', [
		('pid', 'int32_t'),
		('buffer', 'char*', 'uint64_t'),
		('buffer_size', 'uint64_t')
	], [
		('length', 'uint64_t'),
	]),

	('groups', [
		('new_groups', 'const uint32_t*', 'uint64_t'),
		('new_group_count', 'uint64_t'),
		('old_groups', 'uint32_t*', 'uint64_t'),
		('old_group_space', 'uint64_t'),
	], [
		('old_group_count', 'uint64_t'),
	]),

	#
	# kqueue channels
	#

	('kqchan_mach_port_open', [
		('port_name', 'uint32_t'),
		('receive_buffer', 'void*', 'uint64_t'),
		('receive_buffer_size', 'uint64_t'),
		('saved_filter_flags', 'uint64_t'),
	], [
		('socket', '@fd'),
	]),

	('kqchan_proc_open', [
		('pid', 'int32_t'),
		('flags', 'uint32_t'),
	], [
		('socket', '@fd'),
	]),

	#
	# pthread cancelation
	#

	('pthread_kill', [
		('thread_port', 'uint32_t'),
		('signal', 'int32_t'),
	], []),

	('pthread_canceled', [
		('action', 'int32_t'),
	], []),

	('pthread_testcancel', [], []),

	('pthread_markcancel', [
		('thread_port', 'uint32_t'),
	], []),

	#
	# Mach IPC traps
	#

	('task_self_trap', [], [
		('port_name', 'uint32_t'),
	]),

	('host_self_trap', [], [
		('port_name', 'uint32_t'),
	]),

	('thread_self_trap', [], [
		('port_name', 'uint32_t'),
	]),

	('mach_reply_port', [], [
		('port_name', 'uint32_t'),
	]),

	('thread_get_special_reply_port', [], [
		('port_name', 'uint32_t'),
	]),

	('mach_msg_overwrite', [
		('msg', 'void*', 'uint64_t'),
		('option', 'int32_t'),
		('send_size', 'uint32_t'),
		('rcv_size', 'uint32_t'),
		('rcv_name', 'uint32_t'),
		('timeout', 'uint32_t'),
		('priority', 'uint32_t'),
		('rcv_msg', 'void*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	('mach_port_deallocate', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_allocate', [
		('target', 'uint32_t'),
		('right', 'int32_t'),

		# this would be better as a return parameter,
		# but due to the way darlingserver handles Mach IPC calls,
		# we need a pointer into the calling process's memory
		('name', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_mod_refs', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('right', 'int32_t'),
		('delta', 'int32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_move_member', [
		('target', 'uint32_t'),
		('member', 'uint32_t'),
		('after', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_insert_right', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('poly', 'uint32_t'),
		('polyPoly', 'int32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_insert_member', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('pset', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_extract_member', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('pset', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_construct', [
		('target', 'uint32_t'),
		('options', 'void*', 'uint64_t'),
		('context', 'uint64_t'),
		('name', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_destruct', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('srdelta', 'int32_t'),
		('guard', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_guard', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('guard', 'uint64_t'),
		('strict', 'bool'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_unguard', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('guard', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_request_notification', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('msgid', 'int32_t'),
		('sync', 'uint32_t'),
		('notify', 'uint32_t'),
		('notifyPoly', 'uint32_t'),
		('previous', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_get_attributes', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('flavor', 'int32_t'),
		('info', 'void*', 'uint64_t'),
		('count', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('mach_port_type', [
		('target', 'uint32_t'),
		('name', 'uint32_t'),
		('ptype', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	('task_for_pid', [
		('target_tport', 'uint32_t'),
		('pid', 'int32_t'),
		('t', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX),

	('task_name_for_pid', [
		('target_tport', 'uint32_t'),
		('pid', 'int32_t'),
		('t', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX),

	('task_read_for_pid', [
		('target_tport', 'uint32_t'),
		('pid', 'int32_t'),
		('t', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX | XNU_TRAP_NO_DTAPE_DEF),

	('task_inspect_for_pid', [
		('target_tport', 'uint32_t'),
		('pid', 'int32_t'),
		('t', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX | XNU_TRAP_NO_DTAPE_DEF),

	('pid_for_task', [
		('t', 'uint32_t'),
		('pid', 'int32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX),

	#
	# Mach VM traps
	#

	('mach_vm_allocate', [
		('target', 'uint32_t'),
		('addr', 'uint64_t*', 'uint64_t'),
		('size', 'uint64_t'),
		('flags', 'int32_t'),
	], [], XNU_TRAP_CALL),

	('mach_vm_deallocate', [
		('target', 'uint32_t'),
		('address', 'uint64_t'),
		('size', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOSUFFIX_ARGS),

	#
	# Mach semaphore traps
	#

	('semaphore_signal', [
		('signal_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	('semaphore_signal_all', [
		('signal_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	('semaphore_wait', [
		('wait_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	('semaphore_wait_signal', [
		('wait_name', 'uint32_t'),
		('signal_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	('semaphore_timedwait', [
		('wait_name', 'uint32_t'),
		('sec', 'uint32_t'),
		('nsec', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	('semaphore_timedwait_signal', [
		('wait_name', 'uint32_t'),
		('signal_name', 'uint32_t'),
		('sec', 'uint32_t'),
		('nsec', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | ALLOW_INTERRUPTIONS),

	#
	# mach eventlink "traps" (XNU BSD syscalls 496-498: their 64-bit result, count and error, is written to
	# `result` in the caller's memory)
	#

	('mach_eventlink_signal', [
		('eventlink_port', 'uint32_t'),
		('signal_count', 'uint64_t'),
		('result', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('mach_eventlink_wait_until', [
		('eventlink_port', 'uint32_t'),
		('wait_count', 'uint64_t'),
		('deadline', 'uint64_t'),
		('clock_id', 'uint32_t'),
		('option', 'uint32_t'),
		('result', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	('mach_eventlink_signal_wait_until', [
		('eventlink_port', 'uint32_t'),
		('wait_count', 'uint64_t'),
		('signal_count', 'uint64_t'),
		('deadline', 'uint64_t'),
		('clock_id', 'uint32_t'),
		('option', 'uint32_t'),
		('result', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	#
	# mk_timer traps
	#

	('mk_timer_create', [], [
		('port_name', 'uint32_t'),
	]),

	('mk_timer_destroy', [
		('name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	('mk_timer_arm', [
		('name', 'uint32_t'),
		('expire_time', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	('mk_timer_cancel', [
		('name', 'uint32_t'),
		('result_time', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX),

	#
	# psynch calls
	#

	('psynch_cvbroad', [
		('cv', 'void*', 'uint64_t'),
		('cvlsgen', 'uint64_t'),
		('cvudgen', 'uint64_t'),
		('flags', 'uint32_t'),
		('mutex', 'void*', 'uint64_t'),
		('mugen', 'uint64_t'),
		('tid', 'uint64_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_cvclrprepost', [
		('cv', 'void*', 'uint64_t'),
		('cvgen', 'uint32_t'),
		('cvugen', 'uint32_t'),
		('cvsgen', 'uint32_t'),
		('prepocnt', 'uint32_t'),
		('preposeq', 'uint32_t'),
		('flags', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_cvsignal', [
		('cv', 'void*', 'uint64_t'),
		('cvlsgen', 'uint64_t'),
		('cvugen', 'uint32_t'),
		('threadport', 'int32_t'),
		('mutex', 'void*', 'uint64_t'),
		('mugen', 'uint64_t'),
		('tid', 'uint64_t'),
		('flags', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_cvwait', [
		('cv', 'void*', 'uint64_t'),
		('cvlsgen', 'uint64_t'),
		('cvugen', 'uint32_t'),
		('mutex', 'void*', 'uint64_t'),
		('mugen', 'uint64_t'),
		('flags', 'uint32_t'),
		('sec', 'int64_t'),
		('nsec', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	('psynch_mutexdrop', [
		('mutex', 'void*', 'uint64_t'),
		('mgen', 'uint32_t'),
		('ugen', 'uint32_t'),
		('tid', 'uint64_t'),
		('flags', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_mutexwait', [
		('mutex', 'void*', 'uint64_t'),
		('mgen', 'uint32_t'),
		('ugen', 'uint32_t'),
		('tid', 'uint64_t'),
		('flags', 'uint32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	('psynch_rw_rdlock', [
		('rwlock', 'void*', 'uint64_t'),
		('lgenval', 'uint32_t'),
		('ugenval', 'uint32_t'),
		('rw_wc', 'uint32_t'),
		('flags', 'int32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	('psynch_rw_unlock', [
		('rwlock', 'void*', 'uint64_t'),
		('lgenval', 'uint32_t'),
		('ugenval', 'uint32_t'),
		('rw_wc', 'uint32_t'),
		('flags', 'int32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('psynch_rw_wrlock', [
		('rwlock', 'void*', 'uint64_t'),
		('lgenval', 'uint32_t'),
		('ugenval', 'uint32_t'),
		('rw_wc', 'uint32_t'),
		('flags', 'int32_t'),
	], [
		('retval', 'uint32_t'),
	], XNU_BSD_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	#
	# debug calls
	#

	('debug_list_processes', [], [
		('process_count', 'uint64_t'),
		('fd', '@fd'),
	], UNMANAGED_CALL),

	('debug_list_ports', [
		('process', 'uint32_t'),
	], [
		('port_count', 'uint64_t'),
		('fd', '@fd'),
	], UNMANAGED_CALL),

	('debug_list_members', [
		('process', 'uint32_t'),
		('portset', 'uint32_t'),
	], [
		('port_count', 'uint64_t'),
		('fd', '@fd'),
	], UNMANAGED_CALL),

	('debug_list_messages', [
		('process', 'uint32_t'),
		('port', 'uint32_t'),
	], [
		('message_count', 'uint64_t'),
		('fd', '@fd'),
	], UNMANAGED_CALL),

	#
	# fileports
	#

	('fileport_makeport', [
		('fd', '@fd'),
	], [
		('port_name', 'uint32_t'),
	]),

	('fileport_makefd', [
		('port_name', 'uint32_t'),
	], [
		('fd', '@fd'),
	]),

	#
	# system configuration
	#
	# `config` points to a `dserver_system_config_t` (see rpc-supplement.h)
	# and `config_size` must be its size.
	#

	('set_system_config', [
		('config', 'const void*', 'uint64_t'),
		('config_size', 'uint64_t'),
	], []),

	('get_system_config', [
		('config', 'void*', 'uint64_t'),
		('config_size', 'uint64_t'),
	], []),

	('wait_system_config', [], [], ALLOW_INTERRUPTIONS),

	#
	# host process IDs
	#
	# Darling processes live in their own PID namespace. Protocols shared with
	# host programs (e.g. EWMH's _NET_WM_PID) need the PID as the host sees it.
	#

	# the calling process's PID in the host's PID namespace
	('host_pid', [], [
		('host_pid', 'int32_t'),
	]),

	# the (namespaced) PID of the Darling process with the given host PID;
	# fails with ESRCH for any other host process
	('pid_for_host_pid', [
		('host_pid', 'int32_t'),
	], [
		('pid', 'int32_t'),
	]),

	#
	# platform identity
	#
	# `identity` points to a `dserver_platform_identity_t` (see rpc-supplement.h)
	# and `identity_size` must be its size.
	#

	('set_platform_identity', [
		('identity', 'const void*', 'uint64_t'),
		('identity_size', 'uint64_t'),
	], []),

	('get_platform_identity', [
		('identity', 'void*', 'uint64_t'),
		('identity_size', 'uint64_t'),
	], []),

	#
	# code signing
	#
	# See `dserver_cs_state_t` in rpc-supplement.h. `pid` 0 means the calling process.
	#

	# registers the image the calling process starts from (mldr calls this once per exec);
	# darlingserver reads it itself. `image` may be -1 when it could not be opened.
	# under the enforce policy, fails with EPERM when the process may not register (again).
	('cs_register_image', [
		('image', '@fd'),
		('image_offset', 'uint64_t'),
	], [
		('flags', 'uint32_t'),
	]),

	# `state` points to a `dserver_cs_state_t` and `state_size` must be its size
	('cs_get_state', [
		('pid', 'int32_t'),
		('state', 'void*', 'uint64_t'),
		('state_size', 'uint64_t'),
	], []),

	# copies the (DER, if `der` is set) entitlements blob of a process, header included;
	# `length` is its full length (0 if there is none). fails with ERANGE, after copying
	# nothing, when the buffer is too small.
	('cs_copy_entitlements', [
		('pid', 'int32_t'),
		('der', 'bool'),
		('buffer', 'void*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	# the `csops` operations that change flags; only some flags may be set, and fewer cleared.
	# allowed for the process itself and for root; library validation (CS_REQUIRE_LV and
	# CS_FORCED_LV) only for the process itself. returns the new flags.
	('cs_update_flags', [
		('pid', 'int32_t'),
		('set_flags', 'uint32_t'),
		('clear_flags', 'uint32_t'),
	], [
		('flags', 'uint32_t'),
	]),

	# records that the calling process called ptrace(PT_DENY_ATTACH)
	('cs_deny_attach', [], []),

	# verifies an image (a library dyld is about to map) without registering it; also says
	# whether the calling process's library validation policy would accept it. `page_size_log2`
	# is the CodeDirectory's hash page size (0 when there is none).
	('cs_verify_image', [
		('image', '@fd'),
		('image_offset', 'uint64_t'),
	], [
		('status', 'uint32_t'),
		('flags', 'uint32_t'),
		('code_limit', 'uint64_t'),
		('page_size_log2', 'uint32_t'),
		('library_validation_ok', 'bool'),
	]),

	# records that the calling process applied a sandbox profile (`DSERVER_CS_SANDBOXED`);
	# Darling enforces no sandbox, so this only changes what the process reports
	('cs_mark_sandboxed', [], []),

	# Let XNU
	# validate the count and copy the result into the calling task.
	('mach_generate_activity_id', [
		('target', 'uint32_t'),
		('count', 'int32_t'),
		('activity_id', 'uint64_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX),

	# the LC_UUID of the main executable the process was started from (16 bytes, as
	# `proc_pidinfo(PROC_PIDUNIQIDENTIFIERINFO)` reports it in `p_uuid`). `set` is called by the
	# loader about the image it loads; `get` reads another process's value (ESRCH when no
	# such process; all zeros when the image has no LC_UUID).
	('set_executable_uuid', [
		('uuid', 'const void*', 'uint64_t'),
	], []),

	('get_executable_uuid', [
		('pid', 'int32_t'),
		('uuid', 'void*', 'uint64_t'),
	], []),

	#
	# IOSurface service
	#
	# The surfaces IOSurface.framework shares between processes (see "IOSurface service" in
	# rpc-supplement.h). A surface is named by the ID `iosurface_retain` returns.
	#

	# holds the surface whose shared memory object is `memory` for the calling process (once more
	# if it already does) and returns its ID. a surface the service does not know yet gets
	# `id_hint` if that is not 0 and not in use, or a new ID. `flags` (DSERVER_IOSURFACE_GLOBAL) and
	# `counter_offset` apply to a new surface only; see rpc-supplement.h for the counter.
	('iosurface_retain', [
		('memory', '@fd'),
		('id_hint', 'uint32_t'),
		('flags', 'uint32_t'),
		('counter_offset', 'uint32_t'),
	], [
		('surface_id', 'uint32_t'),
	]),

	# drops one hold of the calling process
	('iosurface_release', [
		('surface_id', 'uint32_t'),
	], []),

	# the shared memory object of a global surface, or of one the caller holds (ENOENT otherwise);
	# the caller holds it only once it retains it through the descriptor
	('iosurface_lookup', [
		('surface_id', 'uint32_t'),
	], [
		('memory', '@fd'),
	]),

	# offers `buffer`, described by the `dserver_iosurface_gpu_buffer_t` at `info`, as the
	# surface's GPU buffer. the first buffer offered is kept; the kept one is returned (as
	# `published`, with its description written to `info`) and the caller counts as importing it.
	('iosurface_publish_gpu_buffer', [
		('surface_id', 'uint32_t'),
		('buffer', '@fd'),
		('info', 'void*', 'uint64_t'),
		('info_size', 'uint64_t'),
	], [
		('published', '@fd'),
	]),

	# the surface's GPU buffer and its description (written to `info`); ENOENT if it has none
	('iosurface_copy_gpu_buffer', [
		('surface_id', 'uint32_t'),
		('info', 'void*', 'uint64_t'),
		('info_size', 'uint64_t'),
	], [
		('buffer', '@fd'),
	]),

	# records how the calling process uses the surface (DSERVER_IOSURFACE_USAGE_* bits, added to
	# those recorded before)
	('iosurface_set_usage', [
		('surface_id', 'uint32_t'),
		('usage', 'uint32_t'),
	], []),

	# the number of processes holding the surface, how many of them may read its memory, and
	# DSERVER_IOSURFACE_STATE_* flags; ENOENT once no process holds it
	('iosurface_get_state', [
		('surface_id', 'uint32_t'),
	], [
		('holders', 'uint32_t'),
		('memory_users', 'uint32_t'),
		('flags', 'uint32_t'),
	]),

	#
	# shared message queues (see darlingserver/mach-sq.h)
	#

	# gives the calling task its shared message queue region: `s_object` is mapped read-only by the task,
	# `q_object` read-write; both are DSQ_S_SIZE/DSQ_Q_SIZE bytes. fails with EEXIST if it already has one
	('mach_sq_attach', [], [
		('s_object', '@fd'),
		('q_object', '@fd'),
	]),

	# a receive-only mach_msg() on a port in shared-queue mode. the same as mach_msg_overwrite with
	# MACH_RCV_MSG only, except that when the port's shared queue is empty and the receive would wait,
	# it returns DSQ_RCV_WAIT_LOCALLY at once so that the task waits for the queue itself
	('mach_msg_sq_receive', [
		('msg', 'void*', 'uint64_t'),
		('option', 'int32_t'),
		('rcv_size', 'uint32_t'),
		('rcv_name', 'uint32_t'),
		('timeout', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NOSUFFIX | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),
	# another process's guest credentials (the uid/gid of its audit token), as XNU
	# reports them per process in proc_pidinfo and KERN_PROC.
	('process_uidgid', [
		('pid', 'int32_t'),
	], [
		('uid', 'int32_t'),
		('gid', 'int32_t'),
	]),

	# for a tracer's wait4(): whether a process it traces is held while its debugger handles a signal exception that
	# no earlier call reported. Reports each stop once; `signal` is the BSD signal number, 0 if there is nothing to
	# report, and -1 if it is classically traced (ptrace_classic) and all its stops have been reported. Only the
	# target's tracer may ask (-EPERM otherwise).
	('take_sigexc_stop', [
		('target', 'int32_t'),
	], [
		('signal', 'int32_t'),
	]),

	# kernel-control sockets
	('kernel_control_open', [], [
		('fd', '@fd'),
	]),

	('kernel_control_query', [
		('socket', '@fd'),
	], [
		('unit', 'uint32_t'),
	]),

	('kernel_control_attach_utun', [
		('socket', '@fd'),
		('tunnel', '@fd'),
	], [
		('unit', 'uint32_t'),
	]),

	('kernel_control_set_channel', [
		('socket', '@fd'),
		('enabled', 'bool'),
	], []),

	('kernel_control_channel_id', [
		('socket', '@fd'),
	], [
		('id_first', 'uint64_t'),
		('id_second', 'uint64_t'),
	]),

	('skywalk_open_channel', [
		('id_first', 'uint64_t'),
		('id_second', 'uint64_t'),
		('port', 'uint32_t'),
	], [
		('channel', '@fd'),
	]),
	# Mach voucher traps
	('host_create_mach_voucher', [
		('host', 'uint32_t'),
		('recipes', 'unsigned char*', 'uint64_t'),
		('recipes_size', 'int32_t'),
		('voucher', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('mach_voucher_extract_attr_recipe', [
		('voucher_name', 'uint32_t'),
		('key', 'uint32_t'),
		('recipe', 'unsigned char*', 'uint64_t'),
		('recipe_size', 'uint32_t*', 'uint64_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),

	('spawn_ports_prepare', [
		('names', 'const uint32_t*', 'uint64_t'),
		('bootstrap_count', 'uint32_t'),
		('registered_count', 'uint32_t'),
	], [
		('ticket', 'uint64_t'),
	]),

	('thread_set_voucher', [
		('voucher_name', 'uint32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),
	('thread_set_requested_qos', [
		('qos_tier', 'int32_t'),
		('tier_importance', 'int32_t'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NO_DTAPE_DEF),
	('mach_msg_overwrite_aux', [
		('msg', 'void*', 'uint64_t'),
		('option', 'int32_t'),
		('send_size', 'uint32_t'),
		('rcv_size', 'uint32_t'),
		('rcv_name', 'uint32_t'),
		('timeout', 'uint32_t'),
		('priority', 'uint32_t'),
		('rcv_msg', 'void*', 'uint64_t'),
		('send_auxiliary', 'void*', 'uint64_t'),
		('send_auxiliary_size', 'uint32_t'),
		('rcv_auxiliary', 'void*', 'uint64_t'),
		('rcv_auxiliary_size', 'uint32_t'),
		('rcv_vector', 'bool'),
	], [], XNU_TRAP_CALL | XNU_TRAP_NOPREFIX | XNU_TRAP_NO_DTAPE_DEF | ALLOW_INTERRUPTIONS),

	# Main executable's Mach-O platform, as reported by proc_pidinfo.
	('set_executable_platform', [
		('platform', 'uint32_t'),
	], []),

	('get_executable_platform', [
		('pid', 'int32_t'),
		('platform', 'uint32_t*', 'uint64_t'),
	], []),
	('get_process_unique_identifiers', [
		('pid', 'int32_t'),
		('uuid', 'void*', 'uint64_t'),
	], [
		('unique_id', 'uint64_t'),
		('parent_unique_id', 'uint64_t'),
		('pid_version', 'int32_t'),
	]),
	# Reads the caller's registered image hashes into a dserver_executable_hashes_t.
	# Returns -ENOENT if the image has no registered CodeDirectory hash.
	('cs_get_executable_hashes', [
		('hashes', 'void*', 'uint64_t'),
	], []),
	# The reply payload is a Darwin errno, separate from RPC transport errors.
	('work_interval_ctl', [
		('operation', 'uint32_t'),
		('interval', 'uint64_t'),
		('argument', 'void*', 'uint64_t'),
		('length', 'uint64_t'),
	], [
		('darwin_errno', 'int32_t'),
	]),

	('spawn_ports_apply', [
		('parent_tid', 'int32_t'),
		('ticket', 'uint64_t'),
	], []),

	('spawn_ports_cancel', [
		('ticket', 'uint64_t'),
	], []),
	# Instance reports carry the phase and workload complexity separately
	# from the fixed ABI of the legacy work_interval_ctl notification.
	('work_interval_instance', [
		('phase', 'uint32_t'),
		('interval', 'uint64_t'),
		('start', 'uint64_t'),
		('deadline', 'uint64_t'),
		('finish', 'uint64_t'),
		('complexity', 'uint64_t'),
	], [
		('darwin_errno', 'int32_t'),
	]),

	# F_ADDFILESIGS_FOR_DYLD_SIM validates an Apple software signature independently of the
	# caller's ordinary code-signing policy and returns the signed end within the slice.
	('cs_verify_simulator_loader', [
		('image', '@fd'),
		('image_offset', 'uint64_t'),
		('signature_offset', 'uint64_t'),
		('signature_size', 'uint64_t'),
	], [
		('signed_end', 'uint64_t'),
	]),

	('dataless_materialization', [
		('set', 'bool'),
		('allow', 'bool'),
	], [
		('allowed', 'bool'),
	]),

	('spawn_exec_checkout', [
		('exec_listener_pipe', '@fd'),
		('dataless_policy', 'int32_t'),
		('ports_ticket', 'uint64_t'),
		# A launch requirement for the new image (see launch-requirement.h), or size zero for none.
		('requirement', 'void*', 'uint64_t'),
		('requirement_size', 'uint64_t'),
		# The new image is its own responsible process (see spawn-responsibility.h).
		('disclaim', 'bool'),
	], [
		('generation', 'uint64_t'),
	]),

	('spawn_exec_cancel', [
		('generation', 'uint64_t'),
	], []),

	# Record a signed manager's responsibility for its own child.
	('set_process_responsibility', [
		('pid', 'int32_t'),
		('responsible_pid', 'int32_t'),
	], []),

	('get_process_responsibility', [
		('pid', 'int32_t'),
	], [
		('responsible_pid', 'int32_t'),
	]),

	# Snapshot the signed image only if the PID's current task matches the audit-token version.
	('cs_copy_entitlements_by_audit', [
		('pid', 'int32_t'),
		('pidversion', 'uint32_t'),
		('der', 'bool'),
		('buffer', 'void*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('length', 'uint64_t'),
	]),

	('cs_has_launch_requirement', [], [
		('required', 'bool'),
	]),

	# Register the sealed executable snapshot after checking the requirement from checkout.
	('cs_register_launch_image', [
		('image', '@fd'),
		('image_offset', 'uint64_t'),
	], [
		('flags', 'uint32_t'),
	]),

	# Checks a dyld cache signature without registering a Mach-O image.
	('cs_verify_dyld_cache', [
		('file', '@fd'),
		('signature_offset', 'uint64_t'),
		('signature_size', 'uint64_t'),
	], []),

	# Exports a held IOSurface whose registered backing matches memory.
	# The registry keeps a use for the lifetime of the resulting Mach port.
	('iosurface_create_port', [
		('surface_id', 'uint32_t'),
		('memory', '@fd'),
	], [
		('port_name', 'uint32_t'),
	]),

	# Counts the live independently created export ports for a surface the caller holds.
	('iosurface_port_use_count', [
		('surface_id', 'uint32_t'),
	], [
		('count', 'uint32_t'),
	]),

	# Register the memfd backing a MAP_SHARED|MAP_ANON mapping.
	('register_shared_memory', [
		('memory', '@fd'),
		('address', 'uint64_t'),
		('size', 'uint64_t'),
	], []),

	# Forget mappings removed or replaced by the task.
	('unregister_shared_memory', [
		('address', 'uint64_t'),
		('size', 'uint64_t'),
	], []),

	# Adds an exception port to what spawn_ports_prepare() returned the ticket for.
	('spawn_ports_add_exception', [
		('ticket', 'uint64_t'),
		('mask', 'uint32_t'),
		('port', 'uint32_t'),
		('behavior', 'int32_t'),
		('flavor', 'int32_t'),
	], []),

	# Opens a PF_ROUTE socket.
	('route_socket_open', [], [
		('fd', '@fd'),
	]),

	# Connects a kernel-control socket to the source-address control
	# (com.apple.netsrc).
	('kernel_control_attach_netsrc', [
		('socket', '@fd'),
	], []),

	# Answers the messages written to a PF_ROUTE socket so far.
	('route_socket_sync', [
		('socket', '@fd'),
	], []),

	# NECP client and session descriptors.
	('necp_open', [
		('flags', 'uint32_t'),
	], [
		('fd', '@fd'),
	]),

	('necp_client_action', [
		('socket', '@fd'),
		('action', 'uint32_t'),
		('client_id', 'uint8_t*', 'uint64_t'),
		('client_id_length', 'uint64_t'),
		('buffer', 'uint8_t*', 'uint64_t'),
		('buffer_size', 'uint64_t'),
	], [
		('result', 'int64_t'),
	]),

	('necp_session_open', [
		('flags', 'uint32_t'),
	], [
		('fd', '@fd'),
	]),

	('necp_session_action', [
		('socket', '@fd'),
		('action', 'uint32_t'),
		('input', 'const uint8_t*', 'uint64_t'),
		('input_length', 'uint64_t'),
		('output', 'uint8_t*', 'uint64_t'),
		('output_length', 'uint64_t'),
	], []),

	# For the caller's wait4/waitid: a child (`target`, or -1 for any child of the caller with a pid above `after`)
	# with a stop at start-up (`flags` 1) or a resume from it (`flags` 2) not reported yet; `flags` 4 marks it as
	# reported. `pid` is 0 if there is none; `pending` says whether such an event may still come from a child.
	('start_stop_wait', [
		('target', 'int32_t'),
		('after', 'int32_t'),
		('flags', 'uint32_t'),
	], [
		('pid', 'int32_t'),
		('event', 'int32_t'),
		('pending', 'bool'),
	]),

	# For kill(): whether the signals sent to the process `target`, or to any process if it is 0, are reported to a
	# debugger as exceptions (PT_ATTACHEXC, PT_SIGEXC).
	('signals_reported', [
		('target', 'int32_t'),
	], [
		('reported', 'bool'),
	]),

	# PT_ATTACH and PT_TRACE_ME: `target` is traced the classic way, where a signal stops it until its tracer resumes
	# it (ptrace(2)). Only the tracer or the target may ask.
	('ptrace_classic', [
		('target', 'int32_t'),
	], []),

	# PT_CONTINUE and PT_DETACH of a classically traced process. Ends the stop `target` is held in and delivers the
	# signal `signal` (0: none) in place of the one that stopped it. `classic` says whether the target is traced that
	# way at all, which any process may learn; if it is but is not stopped, EBUSY. `detach` ends the tracing. Only the
	# tracer may resume (-EPERM otherwise).
	('ptrace_resume', [
		('target', 'int32_t'),
		('signal', 'int32_t'),
		('detach', 'bool'),
	], [
		('classic', 'bool'),
	]),

	# For wait4() and waitid(): the caller has reaped its child `pid`, which ended with the BSD wait status `wait_status`.
	# Recorded if another process traces the child: nobody can learn the status from Linux any more.
	('child_reaped', [
		('pid', 'int32_t'),
		('wait_status', 'int32_t'),
	], []),

	# For the wait4() of a tracer: the BSD wait status that the parent of `target` reported (child_reaped). `known` is
	# false if there is none (yet) or the caller did not trace the target. Reports each status once.
	('take_tracee_status', [
		('target', 'int32_t'),
	], [
		('known', 'bool'),
		('wait_status', 'int32_t'),
	]),

	# pthread_setname_np(): the name of the calling thread, at most 63 bytes without the NUL.
	('set_thread_name', [
		('name', 'const char*', 'uint64_t'),
		('name_length', 'uint64_t'),
	], []),

	# proc_pidinfo() with PROC_PIDTHREADINFO (`thread` is the thread's handle) or PROC_PIDTHREADID64INFO (its ID). The
	# name goes to `name`, which has room for 64 bytes.
	('proc_thread_info', [
		('pid', 'int32_t'),
		('thread', 'uint64_t'),
		('by_id', 'bool'),
		('name', 'char*', 'uint64_t'),
	], [
		('user_time', 'uint64_t'),
		('system_time', 'uint64_t'),
		('policy', 'int32_t'),
		('run_state', 'int32_t'),
		('current_priority', 'int32_t'),
		('priority', 'int32_t'),
		('max_priority', 'int32_t'),
	]),

	# proc_pidinfo() with PROC_PIDLISTTHREADS: writes the handles of the process's threads, at most `capacity` of
	# them, as 64-bit values.
	('proc_list_threads', [
		('pid', 'int32_t'),
		('handles', 'uint64_t*', 'uint64_t'),
		('capacity', 'uint64_t'),
	], [
		('count', 'uint64_t'),
	]),
]

ALLOWED_PRIVATE_TYPES = [
	'bool',
	'int8_t',
	'uint8_t',
	'int16_t',
	'uint16_t',
	'int32_t',
	'uint32_t',
	'int64_t',
	'uint64_t',
]

def parse_type(param_tuple, is_public):
	type_str = param_tuple[1].strip()

	if type_str == '@fd':
		type_str = 'int' if is_public else 'int32_t'
	else:
		if not is_public and len(param_tuple) > 2:
			type_str = param_tuple[2].strip()

	if not is_public and type_str not in ALLOWED_PRIVATE_TYPES:
		raise ValueError('Invalid private type: ' + type_str)

	return type_str

# we have to specify alignment for structures members greater than 4 bytes wide because on 32-bit architectures,
# these are 4-byte aligned, but on 64-bit architectures, these are 8-byte aligned. however, we want the same structure
# definitions across architectures, so we specify 8-byte alignment for 8-byte types.

def alignment_for_type(type):
	if type == 'int64_t' or type == 'uint64_t':
		return 8
	else:
		return 0

def alignment_str_for_type(type):
	alignment = alignment_for_type(type)
	if alignment > 0:
		return ' __attribute__((aligned(' + str(alignment) + ')))'
	else:
		return ''

# the type of a field of a message structure
def wire_type(type):
	return 'dserver_rpc_bool_t' if type == 'bool' else type

# The parameters that point to one scalar in the caller's memory, which the server reads or writes in its own byte order,
# and the bswap builtin for each type. (Arrays, such as the group lists, and buffers are left to the caller.)
SCALAR_POINTER_SWAPS = {
	'uint32_t*': '__builtin_bswap32',
	'int32_t*': '__builtin_bswap32',
	'uint64_t*': '__builtin_bswap64',
}
ARRAY_POINTER_PARAMETERS = ['new_groups', 'old_groups']

def scalar_pointer_swap(param_tuple):
	if len(param_tuple) < 3 or param_tuple[0] in ARRAY_POINTER_PARAMETERS:
		return None
	return SCALAR_POINTER_SWAPS.get(param_tuple[1].strip())

def is_fd(param_tuple):
	return param_tuple[1] == '@fd'

if len(sys.argv) < 5:
	sys.exit("Usage: " + sys.argv[0] + " <public-header-path> <internal-header-path> <library-source-path> <library-import>")

os.makedirs(os.path.dirname(sys.argv[1]), exist_ok=True)
os.makedirs(os.path.dirname(sys.argv[2]), exist_ok=True)
os.makedirs(os.path.dirname(sys.argv[3]), exist_ok=True)

def to_camel_case(snake_str):
	components = snake_str.split('_')
	return ''.join(x.title() for x in components)

# A call's number is a hash of its name and parameters, so a client and a server built from different tables
# never take a number to mean different things. checkin stays 1 and carries its hash in a hidden `abi` field,
# which tells the server that the client numbers its calls this way at all.
def call_hash(call):
	signature = lambda parameters: [(p[0], p[1].strip(), p[-1].strip()) for p in parameters]
	text = repr((call[0], signature(call[1]), signature(call[2])))
	return int.from_bytes(hashlib.sha256(text.encode()).digest()[:4], 'big')

# the fields of a message body: the parameters, and checkin's hidden one
def wire_parameters(call_name, parameters):
	return parameters + [('abi', 'uint32_t')] if call_name == 'checkin' else parameters

CALLNUM_S2C = 0x52cca12
CALLNUM_PUSH_REPLY = 0xbadca11

call_numbers = {}
# 0x52cca11: DSERVER_S2C_CALL_NUMBER_WITHOUT_SEQUENCE, which must stay recognizable
used_numbers = { 0, 1, CALLNUM_S2C, 0x52cca11, CALLNUM_PUSH_REPLY }
checkin_abi = 0
for call in calls:
	if call[0] == 'checkin':
		call_numbers[call[0]] = 1
		checkin_abi = call_hash(call)
		continue
	number = call_hash(call) & 0x7fffffff
	if len(call) >= 4 and (call[3] & UNMANAGED_CALL) != 0:
		number |= 0x80000000
	if number in used_numbers or (number & 0x7fffffff) == 0:
		raise ValueError('Call number of ' + call[0] + ' is zero or already taken')
	used_numbers.add(number)
	call_numbers[call[0]] = number
# an old client's checkin most likely has zeros where `abi` is now
if checkin_abi == 0:
	raise ValueError('The checkin abi is zero')

public_header = open(sys.argv[1], "w")
internal_header = open(sys.argv[2], "w")
library_source = open(sys.argv[3], "w")
library_import = sys.argv[4]

license_header = """\
// This file has been auto-generated by generate-rpc-wrappers.py for use with darlingserver

/**
 * This file is part of Darling.
 *
 * Copyright (C) {} Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

""".format(datetime.now().year)

public_header.write(license_header)
library_source.write(license_header)
internal_header.write(license_header)

public_header.write("""\
#ifndef _DARLINGSERVER_API_H_
#define _DARLINGSERVER_API_H_

#include <sys/types.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// darlingserver's messages are little-endian. A big-endian client (the ppc slice of libsystem_kernel, which runs
// emulated) stores the fields that way through GCC's scalar_storage_order, and gives a bool field the size it has
// in the other clients (one byte; Darwin's ppc ABI gives bool four).
#ifndef DSERVER_RPC_WIRE_BEGIN
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define DSERVER_RPC_BIG_ENDIAN_CLIENT 1
#define DSERVER_RPC_WIRE_BEGIN _Pragma("scalar_storage_order little-endian")
#define DSERVER_RPC_WIRE_END _Pragma("scalar_storage_order default")
typedef uint8_t dserver_rpc_bool_t;
#else
#define DSERVER_RPC_BIG_ENDIAN_CLIENT 0
#define DSERVER_RPC_WIRE_BEGIN
#define DSERVER_RPC_WIRE_END
typedef bool dserver_rpc_bool_t;
#endif
#endif

DSERVER_RPC_WIRE_BEGIN

""")

public_header.write("#define DSERVER_CALL_UNMANAGED_FLAG 0x80000000U\n\n")
public_header.write("#define dserver_rpc_checkin_abi 0x%08xU\n\n" % checkin_abi)
public_header.write("enum dserver_callnum {\n")
# DSERVER_S2C_CALL_NUMBER (rpc-supplement.h)
public_header.write("\tdserver_callnum_s2c = 0x%x,\n" % CALLNUM_S2C)
public_header.write("\tdserver_callnum_push_reply = 0x%x,\n" % CALLNUM_PUSH_REPLY)
public_header.write("\tdserver_callnum_invalid = 0,\n")
for call in calls:
	public_header.write("\tdserver_callnum_%s = 0x%xU,\n" % (call[0], call_numbers[call[0]]))
public_header.write("};\n")

public_header.write("""\

typedef enum dserver_callnum dserver_callnum_t;

#ifndef DSERVER_RPC_HOOKS_ARCHITECTURE
#define DSERVER_RPC_HOOKS_ARCHITECTURE 1
enum dserver_rpc_architecture {
	dserver_rpc_architecture_invalid,
	dserver_rpc_architecture_i386,
	dserver_rpc_architecture_x86_64,
	dserver_rpc_architecture_arm32,
	dserver_rpc_architecture_arm64,
	dserver_rpc_architecture_ppc,
};

typedef enum dserver_rpc_architecture dserver_rpc_architecture_t;
#endif

typedef struct dserver_rpc_callhdr {
	dserver_callnum_t number;
	pid_t pid;
	pid_t tid;
	dserver_rpc_architecture_t architecture;
} dserver_rpc_callhdr_t;

typedef struct dserver_rpc_replyhdr {
	dserver_callnum_t number;
	int code;
} dserver_rpc_replyhdr_t;

typedef struct dserver_rpc_call_push_reply {
	dserver_rpc_callhdr_t header;
	uint64_t reply;
	uint64_t reply_size;
} dserver_rpc_call_push_reply_t;

//
// Debug calls
//

typedef struct dserver_debug_process {
	uint32_t pid;
	uint64_t port_count;
} dserver_debug_process_t;

typedef struct dserver_debug_port {
	uint32_t port_name;
	uint32_t rights;
	uint64_t refs;
	uint64_t messages;
} dserver_debug_port_t;

typedef struct dserver_debug_message {
	uint32_t sender;
	uint64_t size;
} dserver_debug_message_t;

""")

library_source.write("""\
#include {}
#include <darlingserver/rpc-supplement.h>

#if !defined(dserver_rpc_hooks_msghdr_t) || !defined(dserver_rpc_hooks_iovec_t) || !defined(dserver_rpc_hooks_cmsghdr_t) || !defined(DSERVER_RPC_HOOKS_CMSG_SPACE) || !defined(DSERVER_RPC_HOOKS_CMSG_FIRSTHDR) || !defined(DSERVER_RPC_HOOKS_SOL_SOCKET) || !defined(DSERVER_RPC_HOOKS_SCM_RIGHTS) || !defined(DSERVER_RPC_HOOKS_CMSG_LEN) || !defined(DSERVER_RPC_HOOKS_CMSG_DATA) || !defined(DSERVER_RPC_HOOKS_ATTRIBUTE) || !defined(dserver_rpc_hooks_atomic_save_t)
	#error Missing definitions
#endif

#ifndef dserver_rpc_hooks_get_pid
DSERVER_RPC_HOOKS_ATTRIBUTE pid_t dserver_rpc_hooks_get_pid(void);
#endif

#ifndef dserver_rpc_hooks_get_tid
DSERVER_RPC_HOOKS_ATTRIBUTE pid_t dserver_rpc_hooks_get_tid(void);
#endif

#ifndef dserver_rpc_hooks_get_architecture
DSERVER_RPC_HOOKS_ATTRIBUTE dserver_rpc_architecture_t dserver_rpc_hooks_get_architecture(void);
#endif

#ifndef dserver_rpc_hooks_get_server_address
DSERVER_RPC_HOOKS_ATTRIBUTE void* dserver_rpc_hooks_get_server_address(void);
#endif

#ifndef dserver_rpc_hooks_get_server_address_length
DSERVER_RPC_HOOKS_ATTRIBUTE size_t dserver_rpc_hooks_get_server_address_length(void);
#endif

#ifndef dserver_rpc_hooks_memcpy
DSERVER_RPC_HOOKS_ATTRIBUTE void* dserver_rpc_hooks_memcpy(void* destination, const void* source, size_t length);
#endif

#ifndef dserver_rpc_hooks_send_message
DSERVER_RPC_HOOKS_ATTRIBUTE long int dserver_rpc_hooks_send_message(int socket, const dserver_rpc_hooks_msghdr_t* message);
#endif

#ifndef dserver_rpc_hooks_receive_message
DSERVER_RPC_HOOKS_ATTRIBUTE long int dserver_rpc_hooks_receive_message(int socket, dserver_rpc_hooks_msghdr_t* out_message);
#endif

#ifndef dserver_rpc_hooks_get_bad_message_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_bad_message_status(void);
#endif

#ifndef dserver_rpc_hooks_get_communication_error_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_communication_error_status(void);
#endif

#ifndef dserver_rpc_hooks_get_broken_pipe_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_broken_pipe_status(void);
#endif

#ifndef dserver_rpc_hooks_close_fd
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_close_fd(int fd);
#endif

#ifndef dserver_rpc_hooks_get_socket
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_socket(void);
#endif

#ifndef dserver_rpc_hooks_printf
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_printf(const char* format, ...);
#endif

#ifndef dserver_rpc_hooks_atomic_begin
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_atomic_begin(dserver_rpc_hooks_atomic_save_t* atomic_save);
#endif

#ifndef dserver_rpc_hooks_atomic_end
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_atomic_end(dserver_rpc_hooks_atomic_save_t* atomic_save);
#endif

#ifndef dserver_rpc_hooks_get_interrupt_status
DSERVER_RPC_HOOKS_ATTRIBUTE int dserver_rpc_hooks_get_interrupt_status(void);
#endif

#ifndef dserver_rpc_hooks_push_reply
DSERVER_RPC_HOOKS_ATTRIBUTE void dserver_rpc_hooks_push_reply(int socket, const dserver_rpc_hooks_msghdr_t* message, size_t size);
#endif

// Closes the descriptors carried by the SCM_RIGHTS control message of a received message. The receive buffer
// holds one control message, so only the first is examined. The count comes from cmsg_len and the descriptors are
// read in place (alignment padding can hold more than a local array does). Used when a reply is rejected or
// carries descriptors it does not consume, so none of them leak.
static void dserver_rpc_close_received_fds(dserver_rpc_hooks_msghdr_t* message) {{
	if (!message->msg_control || message->msg_controllen < DSERVER_RPC_HOOKS_CMSG_LEN(0)) {{
		return;
	}}
	dserver_rpc_hooks_cmsghdr_t* cmsg = DSERVER_RPC_HOOKS_CMSG_FIRSTHDR(message);
	if (!cmsg || cmsg->cmsg_level != DSERVER_RPC_HOOKS_SOL_SOCKET || cmsg->cmsg_type != DSERVER_RPC_HOOKS_SCM_RIGHTS || cmsg->cmsg_len < DSERVER_RPC_HOOKS_CMSG_LEN(0)) {{
		return;
	}}
	size_t data_length = cmsg->cmsg_len - DSERVER_RPC_HOOKS_CMSG_LEN(0);
	for (size_t fd_index = 0; fd_index < data_length / sizeof(int); ++fd_index) {{
		int received_fd;
		dserver_rpc_hooks_memcpy(&received_fd, (char*)DSERVER_RPC_HOOKS_CMSG_DATA(cmsg) + sizeof(int) * fd_index, sizeof(int));
		dserver_rpc_hooks_close_fd(received_fd);
	}}
}}

""".format(library_import))

internal_header.write("#define DSERVER_VALID_CALLNUM_CASES \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]

	internal_header.write("\tcase dserver_callnum_" + call_name + ": \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_CONSTRUCT_CASES \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	camel_name = to_camel_case(call_name)

	internal_header.write("\tCALL_CASE(" + call_name + ", " + camel_name + "); \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_ENUM_VALUES \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	camel_name = to_camel_case(call_name)

	internal_header.write("\t" + camel_name + " = dserver_callnum_" + call_name + ", \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_CLASS_DECLS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	camel_name = to_camel_case(call_name)

	internal_header.write("\tclass " + camel_name + "; \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_CLASS_DEFS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	flags = call[3] if len(call) >= 4 else 0
	camel_name = to_camel_case(call_name)
	fd_count_in_reply = 0

	internal_header.write(textwrap.indent(textwrap.dedent("""\
		class Call::{1}: public Call, public std::enable_shared_from_this<Call::{1}> {{ \\
			friend class Call; \\
		private: \\
			{2}
		public: \\
			{1}(std::shared_ptr<Thread> thread, dserver_rpc_call_{0}_t* data, Message&& requestMessage): \\
				Call(thread, requestMessage.address(), reinterpret_cast<dserver_rpc_callhdr_t*>(data)){3} \\
				{4}
			{{ \\
		"""), '\t').format(
			call_name,
			camel_name,
			("dserver_call_" + call_name + "_t _body; \\") if len(call_parameters) > 0 else "\\",
			"," if len(call_parameters) > 0 else "",
			"_body(data->body) \\" if len(call_parameters) > 0 else "\\"
		)
	)

	for param in call_parameters:
		param_name = param[0]

		if not is_fd(param):
			continue

		internal_header.write("\t\t\t_body." + param_name + " = requestMessage.extractDescriptorAtSlot(_body." + param_name + "); \\\n")
	internal_header.write("\t\t}; \\\n")

	internal_header.write("\t\t~" + camel_name + "() { \\\n")
	for param in call_parameters:
		param_name = param[0]

		if not is_fd(param):
			continue

		internal_header.write("\t\t\tif (_body." + param_name + " != -1) { \\\n")
		internal_header.write("\t\t\t\tclose(_body." + param_name + "); \\\n")
		internal_header.write("\t\t} \\\n")

	internal_header.write(textwrap.indent(textwrap.dedent("""\
			}}; \\
			virtual Call::Number number() const override {{ \\
				return Call::Number::{0}; \\
			}}; \\
			virtual void processCall() override; \\
		private: \\
		"""), '\t').format(camel_name))

	internal_header.write("\t\tvoid _sendReply(int resultCode")
	for param in reply_parameters:
		param_name = param[0]

		if is_fd(param):
			fd_count_in_reply += 1

		internal_header.write(", " + parse_type(param, False) + " " + param_name)
	internal_header.write(") { \\\n")

	internal_header.write("\t\t\trpcReplyLog.debug() << \"Replying to call #\" << dserver_callnum_" + call_name + " << \" (dserver_callnum_" + call_name + ") from PID \" << _header.pid << \", TID \" << _header.tid << \" with result code \" << resultCode ")

	for param in reply_parameters:
		param_name = param[0]

		internal_header.write("<< \", " + param_name + "=\" << " + param_name + " ")

	internal_header.write("<< rpcReplyLog.endLog; \\\n")

	internal_header.write(textwrap.indent(textwrap.dedent("""\
		Message reply(sizeof(dserver_rpc_reply_{0}_t), 0); \\
		int fdIndex = 0; \\
		reply.setAddress(_replyAddress); \\
		auto replyStruct = reinterpret_cast<dserver_rpc_reply_{0}_t*>(reply.data().data()); \\
		replyStruct->header.number = dserver_callnum_{0}; \\
		replyStruct->header.code = resultCode; \\
		"""), '\t\t\t').format(call_name))

	fd_index = 0
	for param in reply_parameters:
		param_name = param[0]
		val = param_name

		if is_fd(param):
			val = "((" + param_name + " >= 0) ? (fdIndex++) : (-1))"
			internal_header.write("\t\t\tif (" + param_name + " >= 0) { \\\n")
			internal_header.write("\t\t\t\treply.pushDescriptor(" + param_name + "); \\\n")
			internal_header.write("\t\t\t} \\\n")

		internal_header.write("\t\t\treplyStruct->body." + param_name + " = " + val + "; \\\n")
	if call_name == 'checkin':
		internal_header.write("\t\t\treplyStruct->body.abi = dserver_rpc_checkin_abi; \\\n")
	internal_header.write("\t\t\tif (auto thread = _thread.lock()) { \\\n")
	internal_header.write("\t\t\t\tthread->pushCallReply(shared_from_this(), std::move(reply)); \\\n")
	internal_header.write("\t\t\t} else { \\\n")
	internal_header.write("\t\t\t\tCall::sendReply(std::move(reply)); \\\n")
	internal_header.write("\t\t\t} \\\n")
	internal_header.write("\t\t}; \\\n")

	if len(reply_parameters) == 0:
		internal_header.write("\tpublic: \\\n")
		internal_header.write("\t\tvoid sendBasicReply(int resultCode) override { \\\n")
		internal_header.write("\t\t\t_sendReply(resultCode); \\\n")
		internal_header.write("\t\t}; \\\n")

	if (flags & XNU_TRAP_CALL) != 0:
		internal_header.write("\t\tbool isXNUTrap() const override { \\\n")
		internal_header.write("\t\t\treturn true; \\\n")
		internal_header.write("\t\t}; \\\n")

	if (flags & XNU_TRAP_BSD) != 0:
		internal_header.write("\t\tbool isBSDTrap() const override { \\\n")
		internal_header.write("\t\t\treturn true; \\\n")
		internal_header.write("\t\t}; \\\n")
		internal_header.write("\t\tvoid sendBSDReply(int resultCode, uint32_t returnValue) override { \\\n")
		internal_header.write("\t\t\t_sendReply(resultCode, returnValue); \\\n")
		internal_header.write("\t\t}; \\\n")

	internal_header.write("\t}; \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_CLASS_SOURCE_DEFS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	flags = call[3] if len(call) >= 4 else 0
	camel_name = to_camel_case(call_name)

	if (flags & XNU_TRAP_CALL) == 0:
		continue

	# XNU traps return values by writing directly to the calling process's memory at the addresses given as regular call parameters
	if (flags & XNU_TRAP_BSD) != 0:
		if len(reply_parameters) != 1:
			raise RuntimeError("Call marked as a BSD trap does not have exactly 1 reply parameter")
	elif len(reply_parameters) > 0:
		raise RuntimeError("Call marked as an XNU trap has reply parameters")

	internal_header.write("\tvoid DarlingServer::Call::{0}::processCall() {{ \\\n".format(camel_name))

	if (flags & XNU_TRAP_BSD) != 0:
		internal_header.write("\t\tuint32_t* retvalPointer = nullptr; \\\n")
		internal_header.write("\t\t{ \\\n")
		internal_header.write("\t\t\tif (auto thread = _thread.lock()) { \\\n")
		internal_header.write("\t\t\t\tretvalPointer = thread->bsdReturnValuePointer(); \\\n")
		internal_header.write("\t\t\t} \\\n")
		internal_header.write("\t\t}; \\\n")

	internal_header.write("\t\tThread::syscallReturn(dtape_{0}(".format(call_name))

	is_first = True
	for param in call_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
		else:
			internal_header.write(", ")

		internal_header.write("_body.{0}".format(param_name))

	if (flags & XNU_TRAP_BSD) != 0:
		if not is_first:
			internal_header.write(", ")
		internal_header.write("retvalPointer")

	internal_header.write(")); \\\n")
	internal_header.write("\t}; \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_DTAPE_DECLS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	flags = call[3] if len(call) >= 4 else 0
	camel_name = to_camel_case(call_name)

	if (flags & XNU_TRAP_CALL) == 0:
		continue

	internal_header.write("\tint dtape_{0}(".format(call_name))

	is_first = True
	for param in call_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
		else:
			internal_header.write(", ")

		internal_header.write("{0} {1}".format(parse_type(param, False), param_name))

	if (flags & XNU_TRAP_BSD) != 0:
		if not is_first:
			internal_header.write(", ")
		internal_header.write("uint32_t* retval")

	internal_header.write("); \\\n")
internal_header.write("\n")

internal_header.write("#define DSERVER_DTAPE_DEFS \\\n")
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	flags = call[3] if len(call) >= 4 else 0
	camel_name = to_camel_case(call_name)

	if (flags & XNU_TRAP_CALL) == 0 or (flags & XNU_TRAP_NO_DTAPE_DEF) != 0:
		continue

	trap_name = call_name
	if (flags & XNU_TRAP_NOPREFIX) == 0:
		trap_name = "_kernelrpc_" + trap_name
	if (flags & XNU_TRAP_NOSUFFIX) == 0:
		trap_name = trap_name + "_trap"

	trap_args_name = call_name
	if (flags & XNU_TRAP_NOPREFIX) == 0:
		trap_args_name = "_kernelrpc_" + trap_args_name
	if (flags & (XNU_TRAP_NOSUFFIX | XNU_TRAP_NOSUFFIX_ARGS)) == 0:
		trap_args_name = trap_args_name + "_trap"

	internal_header.write("\tint dtape_{0}(".format(call_name))

	is_first = True
	for param in call_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
		else:
			internal_header.write(", ")

		internal_header.write("{0} {1}".format(parse_type(param, False), param_name))

	internal_header.write(") { \\\n")
	internal_header.write("\t\tstruct {0}_args args = {{ \\\n".format(trap_args_name))

	for param in call_parameters:
		param_name = param[0]
		internal_header.write("\t\t\t.{0} = {0}, \\\n".format(param_name))

	internal_header.write("\t\t}; \\\n")
	internal_header.write("\t\treturn {0}(&args); \\\n".format(trap_name))
	internal_header.write("\t}; \\\n")
internal_header.write("\n")

public_header.write("__attribute__((always_inline)) static const char* dserver_callnum_to_string(dserver_callnum_t callnum) {\n")
public_header.write("\tswitch (callnum) {\n")
public_header.write("\t\tcase dserver_callnum_s2c: return \"dserver_callnum_s2c\";\n")
public_header.write("\t\tcase dserver_callnum_push_reply: return \"dserver_callnum_push_reply\";\n")
for call in calls:
	call_name = call[0]
	public_header.write("\t\tcase dserver_callnum_" + call_name + ": return \"dserver_callnum_" + call_name + "\";\n")
public_header.write("\t\tdefault: return (const char*)0;\n")
public_header.write("\t}\n")
public_header.write("};\n\n")

max_call_fd_count = 0
max_reply_fd_count = 0
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	fd_count_in_call = 0
	fd_count_in_reply = 0
	flags = call[3] if len(call) >= 4 else 0
	for param in call_parameters:
		if is_fd(param):
			fd_count_in_call += 1
	for param in reply_parameters:
		if is_fd(param):
			fd_count_in_reply += 1
	if fd_count_in_call > max_call_fd_count:
		max_call_fd_count = fd_count_in_call
	if fd_count_in_reply > max_reply_fd_count:
		max_reply_fd_count = fd_count_in_reply

for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	fd_count_in_call = 0
	fd_count_in_reply = 0
	flags = call[3] if len(call) >= 4 else 0

	call_fields = wire_parameters(call_name, call_parameters)
	reply_fields = wire_parameters(call_name, reply_parameters)

	# define the RPC call body structure
	if len(call_fields) > 0:
		public_header.write("typedef struct dserver_call_" + call_name + " dserver_call_" + call_name + "_t;\n")
		public_header.write("struct dserver_call_" + call_name + " {\n")
		for param in call_fields:
			param_name = param[0]

			if is_fd(param):
				fd_count_in_call += 1

			parsed_type = parse_type(param, False)
			public_header.write("\t" + wire_type(parsed_type) + " " + param_name + alignment_str_for_type(parsed_type) + ";\n")
		public_header.write("};\n")

	# define the RPC call structure
	public_header.write(textwrap.dedent("""\
		typedef struct dserver_rpc_call_{0} dserver_rpc_call_{0}_t;
		struct dserver_rpc_call_{0} {{
			dserver_rpc_callhdr_t header;
		""").format(call_name))
	if len(call_fields) > 0:
		public_header.write("\tdserver_call_" + call_name + "_t body;\n")
	public_header.write("};\n")

	# define the RPC reply body structure
	if len(reply_fields) > 0:
		public_header.write("typedef struct dserver_reply_" + call_name + " dserver_reply_" + call_name + "_t;\n")
		public_header.write("struct dserver_reply_" + call_name + " {\n")
		for param in reply_fields:
			param_name = param[0]

			if is_fd(param):
				fd_count_in_reply += 1

			parsed_type = parse_type(param, False)
			public_header.write("\t" + wire_type(parsed_type) + " " + param_name + alignment_str_for_type(parsed_type) + ";\n")
		public_header.write("};\n")

	# define the RPC reply structure
	public_header.write(textwrap.dedent("""\
		typedef struct dserver_rpc_reply_{0} dserver_rpc_reply_{0}_t;
		struct dserver_rpc_reply_{0} {{
			dserver_rpc_replyhdr_t header;
		""").format(call_name))
	if len(reply_fields) > 0:
		public_header.write("\tdserver_reply_" + call_name + "_t body;\n")
	public_header.write("};\n")

	tmp = "int dserver_rpc_explicit_" + call_name + "(int server_socket"
	public_header.write(tmp)
	library_source.write(tmp)
	for param in call_parameters:
		param_name = param[0]

		tmp = ", "
		tmp += parse_type(param, True) + " " + param_name
		public_header.write(tmp)
		library_source.write(tmp)

	for param in reply_parameters:
		param_name = param[0]

		tmp = ", "
		tmp += parse_type(param, True) + "* out_" + param_name
		public_header.write(tmp)
		library_source.write(tmp)
	public_header.write(");\n\n")
	library_source.write(") {\n")

	# define the RPC call wrapper function
	library_source.write(textwrap.indent(textwrap.dedent("""\
		dserver_rpc_call_{0}_t call = {{
			.header = {{
				.architecture = dserver_rpc_hooks_get_architecture(),
				.pid = dserver_rpc_hooks_get_pid(),
				.tid = dserver_rpc_hooks_get_tid(),
				.number = dserver_callnum_{0},
			}},
		"""), '\t').format(call_name))

	if len(call_parameters) > 0:
		library_source.write("\t\t.body = {\n")
		for param in call_parameters:
			param_name = param[0]
			val = param_name

			if is_fd(param):
				val = "-1"

			# On recent versions of clang, the compiler will throw out an error if there is
			# a mismatch with certain integer types.
			if len(param) > 2:
				# a pointer goes through uintptr_t: converted directly, GCC sign-extends a 32-bit one
				if param[1].strip().endswith('*'):
					val = "(uintptr_t)" + val
				val = "(" + param[2] + ")" + val

			library_source.write("\t\t\t." + param_name + " = " + val + ",\n")
		if call_name == 'checkin':
			library_source.write("\t\t\t.abi = dserver_rpc_checkin_abi,\n")
		library_source.write("\t\t},\n")

	library_source.write("\t};\n")
	library_source.write("\tunion {\n")
	library_source.write("\t\tdserver_rpc_reply_" + call_name + "_t reply;\n")
	library_source.write("\t\tdserver_s2c_call_t s2c;\n")

	# make room for any potetial replies if we need to handle unexpected replies
	if (flags & PUSH_UNKNOWN_REPLIES) != 0:
		for other_call in calls:
			other_call_name = other_call[0]
			other_call_parameters = other_call[1]
			other_reply_parameters = other_call[2]
			other_fd_count_in_reply = 0
			other_flags = other_call[3] if len(other_call) >= 4 else 0
			library_source.write("\t\tdserver_rpc_reply_" + other_call_name + "_t potential_reply_" + other_call_name + ";\n")

	library_source.write("\t} reply_msg;\n")

	# we always allocate space for at least one FD, since S2C calls might send a descriptor
	library_source.write("\tint fds[" + str(max(1, fd_count_in_call, fd_count_in_reply, max_reply_fd_count if (flags & PUSH_UNKNOWN_REPLIES) != 0 else 0)) + "];\n")
	library_source.write("\tint valid_fd_count;\n")
	library_source.write("\tchar controlbuf[DSERVER_RPC_HOOKS_CMSG_SPACE(sizeof(fds))];\n")

	if fd_count_in_call > 0:
		library_source.write("\tvalid_fd_count = 0;\n")
		for param in call_parameters:
			param_name = param[0]

			if not is_fd(param):
				continue

			library_source.write("\tif (" + param_name + " >= 0) {\n")
			library_source.write("\t\tcall.body." + param_name + " = valid_fd_count;\n")
			library_source.write("\t\tfds[valid_fd_count++] = " + param_name + ";\n")
			library_source.write("\t}\n")

	library_source.write(textwrap.indent(textwrap.dedent("""\
		dserver_rpc_hooks_iovec_t call_data = {
			.iov_base = &call,
			.iov_len = sizeof(call),
		};
		dserver_rpc_hooks_msghdr_t callmsg = {
			.msg_name = dserver_rpc_hooks_get_server_address(),
			.msg_namelen = dserver_rpc_hooks_get_server_address_length(),
			.msg_iov = &call_data,
			.msg_iovlen = 1,
		"""), '\t'))

	if fd_count_in_call == 0:
		library_source.write("\t\t.msg_control = NULL,\n")
		library_source.write("\t\t.msg_controllen = 0,\n")
	else:
		library_source.write("\t\t.msg_control = (valid_fd_count > 0) ? controlbuf : NULL,\n")
		library_source.write("\t\t.msg_controllen = (valid_fd_count > 0) ? sizeof(controlbuf) : 0,\n")

	library_source.write("\t};\n")

	if fd_count_in_call > 0:
		library_source.write(textwrap.indent(textwrap.dedent("""\
			if (valid_fd_count > 0) {
				dserver_rpc_hooks_cmsghdr_t* call_cmsg = DSERVER_RPC_HOOKS_CMSG_FIRSTHDR(&callmsg);
				call_cmsg->cmsg_level = DSERVER_RPC_HOOKS_SOL_SOCKET;
				call_cmsg->cmsg_type = DSERVER_RPC_HOOKS_SCM_RIGHTS;
				call_cmsg->cmsg_len = DSERVER_RPC_HOOKS_CMSG_LEN(sizeof(int) * valid_fd_count);
				dserver_rpc_hooks_memcpy(DSERVER_RPC_HOOKS_CMSG_DATA(call_cmsg), fds, sizeof(int) * valid_fd_count);
			}
			"""), '\t'))

	library_source.write(textwrap.indent(textwrap.dedent("""\
		dserver_rpc_hooks_iovec_t reply_data = {
			.iov_base = &reply_msg,
			.iov_len = sizeof(reply_msg),
		};
		dserver_rpc_hooks_msghdr_t replymsg = {
			.msg_name = NULL,
			.msg_namelen = 0,
			.msg_iov = &reply_data,
			.msg_iovlen = 1,
			.msg_control = controlbuf,
			.msg_controllen = sizeof(controlbuf),
		"""), '\t'))

	library_source.write("\t};\n\n")

	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\tdserver_rpc_hooks_atomic_save_t atomic_save;\n")
		library_source.write("\tdserver_rpc_hooks_atomic_begin(&atomic_save);\n\n")

	library_source.write("\tlong int long_status;\n\n")

	library_source.write("retry_send:\n")
	library_source.write("\tlong_status = dserver_rpc_hooks_send_message(server_socket, &callmsg);\n\n")

	library_source.write("\tif (long_status == dserver_rpc_hooks_get_interrupt_status()) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tgoto retry_send;\n")
	else:
		library_source.write("\t\treturn (int)long_status;\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status < 0) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD SEND STATUS: %ld ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);\n")
	library_source.write("\t\treturn (int)long_status;\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status != sizeof(call)) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD SEND LENGTH: %ld (expected %zu) ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status, sizeof(call));\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_communication_error_status();\n")
	library_source.write("\t}\n\n")

	library_source.write("retry_receive:\n")
	# Darling: a pushed unknown reply's recvmsg shrank msg_controllen; restore it before receiving again
	library_source.write("\treplymsg.msg_controllen = sizeof(controlbuf);\n")
	library_source.write("\tlong_status = dserver_rpc_hooks_receive_message(server_socket, &replymsg);\n\n")

	library_source.write("\tif (long_status == dserver_rpc_hooks_get_interrupt_status()) {\n")
	library_source.write("\t\tgoto retry_receive;\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status < 0) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD RECEIVE STATUS: %ld ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status);\n")
	library_source.write("\t\treturn (int)long_status;\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status < sizeof(dserver_rpc_replyhdr_t)) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_close_received_fds(&replymsg);\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD RECEIVE MESSAGE: length=%ld (expected %zu) ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, long_status, sizeof(reply_msg.reply));\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_communication_error_status();\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (reply_msg.reply.header.number != dserver_callnum_" + call_name + ") {\n")
	if (flags & PUSH_UNKNOWN_REPLIES) != 0:
		library_source.write("\t\tdserver_rpc_hooks_push_reply(server_socket, &replymsg, long_status);\n")
		library_source.write("\t\tgoto retry_receive;\n")
	else:
		if (flags & ALLOW_INTERRUPTIONS) == 0:
			library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
		library_source.write("\t\tdserver_rpc_close_received_fds(&replymsg);\n")
		library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD RECEIVE MESSAGE: number=%d (expected %d), code=%d, length=%ld (expected %zu) ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, reply_msg.reply.header.number, dserver_callnum_" + call_name + ", reply_msg.reply.header.code, long_status, sizeof(reply_msg.reply));\n")
		library_source.write("\t\treturn dserver_rpc_hooks_get_communication_error_status();\n")
	library_source.write("\t}\n\n")

	library_source.write("\tif (long_status != sizeof(reply_msg.reply)) {\n")
	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\t\tdserver_rpc_hooks_atomic_end(&atomic_save);\n")
	library_source.write("\t\tdserver_rpc_close_received_fds(&replymsg);\n")
	if call_name == 'checkin':
		library_source.write("\t\tdserver_rpc_hooks_printf(\"*** darlingserver is from another build than this program: rebuild all of Darling from one source ***\\n\");\n")
	library_source.write("\t\tdserver_rpc_hooks_printf(\"*** %d:%d: %s: BAD RECEIVE MESSAGE: number=%d (expected %d), code=%d, length=%ld (expected %zu) ***\\n\", dserver_rpc_hooks_get_pid(), dserver_rpc_hooks_get_tid(), __func__, reply_msg.reply.header.number, dserver_callnum_" + call_name + ", reply_msg.reply.header.code, long_status, sizeof(reply_msg.reply));\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_communication_error_status();\n")
	library_source.write("\t}\n\n")

	if (flags & ALLOW_INTERRUPTIONS) == 0:
		library_source.write("\tdserver_rpc_hooks_atomic_end(&atomic_save);\n\n")

	if fd_count_in_reply != 0:
		library_source.write("\tvalid_fd_count = 0;\n")
		for param in reply_parameters:
			param_name = param[0]

			if not is_fd(param):
				continue

			library_source.write("\tif (reply_msg.reply.body." + param_name + " >= 0) {\n")
			library_source.write("\t\t++valid_fd_count;\n")
			library_source.write("\t}\n")

		# the indices come from the reply body, so they must be checked against the descriptors that were received
		# and each present one must name a different descriptor, or one received descriptor would be returned twice while another stayed open
		fd_fields = ["reply_msg.reply.body." + param[0] for param in reply_parameters if is_fd(param)]
		bad_index_condition = " || ".join(
			[field + " >= valid_fd_count" for field in fd_fields]
			+ ["(" + a + " >= 0 && " + a + " == " + b + ")" for i, a in enumerate(fd_fields) for b in fd_fields[i + 1:]]
		)
		library_source.write(textwrap.indent(textwrap.dedent("""\
			if (valid_fd_count == 0) {
				dserver_rpc_close_received_fds(&replymsg);
			} else {
				dserver_rpc_hooks_cmsghdr_t* reply_cmsg = DSERVER_RPC_HOOKS_CMSG_FIRSTHDR(&replymsg);
				if (!reply_cmsg || reply_cmsg->cmsg_level != DSERVER_RPC_HOOKS_SOL_SOCKET || reply_cmsg->cmsg_type != DSERVER_RPC_HOOKS_SCM_RIGHTS || reply_cmsg->cmsg_len != DSERVER_RPC_HOOKS_CMSG_LEN(sizeof(int) * valid_fd_count)) {
					dserver_rpc_close_received_fds(&replymsg);
					return dserver_rpc_hooks_get_bad_message_status();
				}
				dserver_rpc_hooks_memcpy(fds, DSERVER_RPC_HOOKS_CMSG_DATA(reply_cmsg), sizeof(int) * valid_fd_count);
				if (""" + bad_index_condition + """) {
					for (int fd_index = 0; fd_index < valid_fd_count; ++fd_index) {
						dserver_rpc_hooks_close_fd(fds[fd_index]);
					}
					return dserver_rpc_hooks_get_bad_message_status();
				}
			}
			"""), '\t'))

	if fd_count_in_reply == 0:
		library_source.write("\tdserver_rpc_close_received_fds(&replymsg);\n")

	for param in reply_parameters:
		param_name = param[0]

		if is_fd(param):
			library_source.write("\tif (out_" + param_name + ") {\n")
			library_source.write("\t\t*out_" + param_name + " = (reply_msg.reply.body." + param_name + " >= 0) ? fds[reply_msg.reply.body." + param_name + "] : -1;\n")
			library_source.write("\t} else if (reply_msg.reply.body." + param_name + " >= 0) {\n")
			library_source.write("\t\tdserver_rpc_hooks_close_fd(fds[reply_msg.reply.body." + param_name + "]);\n")
			library_source.write("\t}\n")
		else:
			library_source.write("\tif (out_" + param_name + ") {\n")
			library_source.write("\t\t*out_" + param_name + " = reply_msg.reply.body." + param_name + ";\n")
			library_source.write("\t}\n")

	library_source.write("\treturn reply_msg.reply.header.code;\n")

	library_source.write("};\n\n")

	# declare the RPC call wrapper function
	# (and output the prototype part of the function definition)
	tmp = "int dserver_rpc_" + call_name + "("
	public_header.write(tmp)
	library_source.write(tmp)
	is_first = True
	for param in call_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
			tmp = ""
		else:
			tmp = ", "
		tmp += parse_type(param, True) + " " + param_name
		public_header.write(tmp)
		library_source.write(tmp)

	for param in reply_parameters:
		param_name = param[0]

		if is_first:
			is_first = False
			tmp = ""
		else:
			tmp = ", "
		tmp += parse_type(param, True) + "* out_" + param_name
		public_header.write(tmp)
		library_source.write(tmp)
	public_header.write(");\n\n")
	library_source.write(") {\n")

	library_source.write("\tint server_socket = dserver_rpc_hooks_get_socket();\n")
	library_source.write("\tif (server_socket < 0) {\n")
	library_source.write("\t\treturn dserver_rpc_hooks_get_broken_pipe_status();\n")
	library_source.write("\t}\n\n")

	# a big-endian client passes the scalars the server reads or writes through a pointer in the server's byte order
	swapped = [param for param in call_parameters if scalar_pointer_swap(param)]
	if len(swapped) > 0:
		library_source.write("#if DSERVER_RPC_BIG_ENDIAN_CLIENT\n")
		for param in swapped:
			param_name = param[0]
			swap = scalar_pointer_swap(param)
			base_type = param[1].strip()[:-1]
			library_source.write("\t" + base_type + " " + param_name + "_wire;\n")
			library_source.write("\t" + base_type + "* const " + param_name + "_caller = " + param_name + ";\n")
			library_source.write("\tif (" + param_name + " != NULL) {\n")
			library_source.write("\t\t" + param_name + "_wire = " + swap + "(*" + param_name + ");\n")
			library_source.write("\t\t" + param_name + " = &" + param_name + "_wire;\n")
			library_source.write("\t}\n")
		library_source.write("#endif\n")

	library_source.write("\tint status = dserver_rpc_explicit_" + call_name + "(server_socket")

	for param in call_parameters:
		param_name = param[0]

		tmp = ", "
		tmp += param_name
		library_source.write(tmp)

	for param in reply_parameters:
		param_name = param[0]

		tmp = ", "
		tmp += "out_" + param_name
		library_source.write(tmp)

	library_source.write(");\n")

	if len(swapped) > 0:
		library_source.write("#if DSERVER_RPC_BIG_ENDIAN_CLIENT\n")
		for param in swapped:
			param_name = param[0]
			swap = scalar_pointer_swap(param)
			library_source.write("\tif (" + param_name + "_caller != NULL) {\n")
			library_source.write("\t\t*" + param_name + "_caller = " + swap + "(" + param_name + "_wire);\n")
			library_source.write("\t}\n")
		library_source.write("#endif\n")

	library_source.write("\treturn status;\n")

	library_source.write("};\n\n")

public_header.write("// we don't care about multiple evaluation here\n")
public_header.write("#define dserver_rpc_helper_max(a, b) (((b) > (a)) ? (b) : (a))\n\n")

curr_call_len_str = "0"
curr_reply_len_str = "0"
for call in calls:
	call_name = call[0]
	call_parameters = call[1]
	reply_parameters = call[2]
	flags = call[3] if len(call) >= 4 else 0
	curr_call_len_str = "(dserver_rpc_helper_max(sizeof(dserver_rpc_call_" + call_name + "_t), " + curr_call_len_str + "))"
	curr_reply_len_str = "(dserver_rpc_helper_max(sizeof(dserver_rpc_reply_" + call_name + "_t), " + curr_reply_len_str + "))"

public_header.write("#define DSERVER_RPC_CALL_MAX_LENGTH " + curr_call_len_str + "\n")
public_header.write("#define DSERVER_RPC_REPLY_MAX_LENGTH " + curr_reply_len_str + "\n")
public_header.write("#define DSERVER_RPC_CALL_MAX_FD_COUNT " + str(max_call_fd_count) + "\n")
public_header.write("#define DSERVER_RPC_REPLY_MAX_FD_COUNT " + str(max_reply_fd_count) + "\n\n")

public_header.write("""\
DSERVER_RPC_WIRE_END

#ifdef __cplusplus
};
#endif

#endif // _DARLINGSERVER_API_H_
""")

public_header.close()
internal_header.close()
library_source.close()
