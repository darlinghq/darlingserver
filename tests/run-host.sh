#!/bin/bash
# Usage: tests/run-host.sh <test> [source-root]
#
# Builds tests/host/<test>_test.cpp and runs it. No darlingserver build is needed.
#   message_*  links <source-root>/src/message.cpp, compiled unchanged (real sockets, real MessageQueue).
#   workqueue_*  header-only: includes <source-root>/internal-include/darlingserver/workers.hpp unchanged;
#              SINGLE_THREADED=0 builds it as the multi-threaded queue.
#   registry   header-only: includes the real Registry template with forward-declared Process/Thread;
#              exercises native locking and allocation-failure rollback.
#   stack_pool links the real StackPool with native mappings; checks bounded retention and reuse.
#   monitor_registration includes the monitor registry and Monitor methods cut out of
#              <source-root>/src/server.cpp, with native epoll, descriptors and allocation failures.
#   vchroot    includes the real getter, setter, RPC methods and generated destructor;
#              checks replacement failures and path replies with native descriptors.
#   logging    links <source-root>/src/logging.cpp, compiled unchanged against stand-in server, process
#              and thread headers (tests/host/logging-stubs).
#   call_*     includes Call::callFromMessage cut verbatim out of <source-root>/src/call.cpp
#              (tests/host/extract-function.py) against stand-in types (tests/host/call_stubs.hpp).
#   system_config  links <source-root>/src/system-config.cpp and duct-tape/src/csr.c, compiled unchanged;
#              <sys/csr.h> comes from the imported XNU headers.
#   process_fork_architecture  includes the Process constructor cut out of <source-root>/src/process.cpp
#              (tests/host/process-ctor-inc.sh); checks architecture and native lifetime descriptor ownership.
#   process_region_lookup  includes Process::_queryRegion(), memoryRegionInfo() and getNextRegion() cut out of
#              <source-root>/src/process.cpp (tests/host/extract-static.sh) with the maps helpers they call, and checks
#              that a lookup of an unmapped address is answered without reading the maps text, and that the maps
#              text is read through Thread::runBlocking(). A Process stand-in looks up this process.
#   process_state  includes closeInheritedFds() and sanitizeProcessState() cut out of
#              <source-root>/src/darlingserver.cpp (tests/host/extract-static.sh).
#   prefix_preinit  includes openDirBelowWalk(), openDirBelow(), wipeDir() and darlingPreInit() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh) and runs them on prefixes in a private directory, then,
#              where user namespaces allow it, on prefixes with mounts under /var/run; a second build without
#              SYS_openat2 runs the same checks through the openat walk.
#   launchd_handshake  includes sendReadyByte() and readReadyByte() cut out of
#              <source-root>/src/darlingserver.cpp (tests/host/extract-static.sh).
#   overlay_usable  includes overlayIsUsable(), mountOverlayfs() and showImageDirectoriesInPrefix() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh): injected errors, and real overlays in a new user namespace.
#   fuse_overlay  includes mountFuseOverlayfs() and unmountAfterServer() cut out of <source-root>/src/darlingserver.cpp
#              with what they use (tests/host/extract-static.sh): real fuse-overlayfs mounts in new user namespaces
#              (exits 77 where there can be none).
#   guest_core_limit  includes guestCoreLimit() cut out of <source-root>/src/darlingserver.cpp
#              (tests/host/extract-static.sh) and crashes a child under the limit it gives.
#   hw_breakpoints  links <source-root>/src/hw-breakpoints.cpp, compiled unchanged; arms real perf breakpoint events
#              on itself where the host allows them, and skips those checks where it does not.
#   socket_path_length  includes checkSocketPathLength() cut out of <source-root>/src/server.cpp
#              (tests/host/extract-static.sh); paths under, at and over the sun_path limit.
#   prefix_setup  links <source-root>/src/prefix-setup.cpp, compiled unchanged, and runs it as the
#              current (unprivileged) user in a private directory.
#   run_mode  links <source-root>/src/run-mode.cpp, compiled unchanged; checks the mode decision, in
#              children that make their own user namespaces, and the libexec override rule.
#   thread_discovery  includes findThreadByStackHint() cut out of <source-root>/src/thread.cpp
#              (tests/host/extract-static.sh) and runs it against the threads of a child process.
#   thread_id_lookup  includes readInnermostNSpid(), probeThreadByNSID() and scanThreadByNSID() cut out of
#              <source-root>/src/thread.cpp and looks up the threads of a child in its own PID namespace.
#   kernel_sync includes Thread::kernelSync() cut out of <source-root>/src/thread.cpp;
#              checks native early completion and controlled notification lifetime ordering.
#   voucher_ledger  includes thread_replace_voucher() and what uses it cut out of <source-root>/duct-tape/src/thread.c
#              (tests/host/extract-static.sh); checks that the old voucher's ledger is billed before the voucher goes.
#   thread_cpu_time  includes <source-root>/internal-include/darlingserver/thread-cpu-time.hpp and reads the CPU time of
#              a child that works for a few milliseconds at a time (exits 77 where the kernel keeps no such times).
#   uninterruptible_wait  includes the functions that begin, interrupt and end a wait, cut out of <source-root>/duct-tape/src/thread.c
#              and locks.c (tests/host/uninterruptible-wait-inc.sh); a signal or a death arrives during the wait.
#   kqchan_send_stall  includes Kqchan::setup() and the send methods cut out of <source-root>/src/kqchan.cpp
#              (tests/host/kqchan-send-inc.sh) with the real <source-root>/src/message.cpp and the monitor registry
#              from src/server.cpp; sendmmsg() fails with ENOBUFS and ENOMEM on request, and a native epoll loop dispatches monitors.
#   microthread_migration  includes the scheduler, continuation, suspend and return functions cut out of
#              <source-root>/src/thread.cpp (tests/host/microthread-inc.sh) and migrates a microthread across OS threads.
#   thread_death  includes Thread::notifyDead(), _scheduleRelease() and the scheduler cut out of <source-root>/src/thread.cpp;
#              a worker ends the active call and the thread is released while notifyDead() runs.
#   blocking_offload  includes Thread::runBlocking() and the scheduler, suspend and resume functions cut out of
#              <source-root>/src/thread.cpp with the real workers.hpp, and checks that calls go on while one call's
#              blocking work runs; BENCH="<seconds> [calls]" also prints a latency benchmark.
#   iosurface_registry  links <source-root>/src/iosurface.cpp, compiled unchanged.
#   platform_identity  links <source-root>/src/platform-identity.cpp, compiled unchanged, and the host's libcrypto.
#   code_signing  links <source-root>/src/code-signing.cpp and trust-store.cpp with the parser and runs
#              against tests/fixtures/codesign; also checks what tools/dc-trustcache.py writes.
#   launch_category  links <source-root>/src/code-signing.cpp twice: unchanged, and with a root certificate made
#              for the run in place of Apple's; checks which certificate chains count as Developer ID.
#   codesign   links <source-root>/src/codesign (the code signature parser), compiled unchanged, the host's
#              libcrypto and libxml2, and runs against tests/fixtures/codesign of this checkout.
# SANITIZE overrides the sanitizer list (ASan needs far more address space than `ulimit -v` allows).
# <source-root> defaults to this checkout; pass a checkout or `git archive` of another revision to
# run the same test against it (that is how a test is shown to fail before its fix).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
test=$1
root=$(cd "${2:-$here/..}" && pwd)
cxx=${CXX:-c++}
cc=${CC:-cc}
work=$(mktemp -d)
arg=$work
trap 'rm -rf "$work"' EXIT

flags="-std=c++17 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined -I$root/internal-include"
case $test in
	message_*)
		$cxx $flags -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/message.cpp" "$here/host/log_stub.cpp"
		;;
	workqueue_*)
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h" # config.hpp only needs these two names
		$cxx $flags -I"$work" -pthread -DDSERVER_SINGLE_THREADED=${SINGLE_THREADED:-1} -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	registry)
		$cxx -I"$here/host/registry-stubs" $flags -Wall -Wextra -Werror -pthread \
			-o "$work/t" "$here/host/registry_test.cpp"
		;;
	stack_pool)
		$cxx $flags -Wall -Wextra -Werror -pthread -o "$work/t" \
			"$here/host/stack_pool_test.cpp" "$root/src/stack-pool.cpp"
		;;
	monitor_registration)
		sh "$here/host/monitor-registration-inc.sh" "$root" "$work/monitor_registration.inc"
		$cxx $flags -Wall -Wextra -Werror -pthread -DMONITOR_REGISTRATION_INC="\"$work/monitor_registration.inc\"" \
			-o "$work/t" "$here/host/monitor_registration_test.cpp" "$root/src/utility.cpp"
		;;
	vchroot)
		sh "$here/host/vchroot-inc.sh" "$root" "$work/vchroot"
		$cxx $flags -Wall -Wextra -Werror -pthread -I"$work/vchroot/include" \
			-DVCHROOT_PROCESS_INC="\"$work/vchroot/process.inc\"" -DVCHROOT_CALL_INC="\"$work/vchroot/call.inc\"" \
			-DVCHROOT_DESTRUCTOR_INC="\"$work/vchroot/destructor.inc\"" -DVCHROOT_UTILITY_SOURCE="\"$root/src/utility.cpp\"" \
			-o "$work/t" "$here/host/vchroot_test.cpp"
		;;
	kqchan_send_stall)
		sh "$here/host/monitor-registration-inc.sh" "$root" "$work/monitor_registration.inc"
		sh "$here/host/kqchan-send-inc.sh" "$root" "$work/kqchan_send.inc"
		$cxx -I"$here/host/kqchan-stubs" $flags -pthread -DMONITOR_REGISTRATION_INC="\"$work/monitor_registration.inc\"" \
			-DKQCHAN_SEND_INC="\"$work/kqchan_send.inc\"" -o "$work/t" "$here/host/${test}_test.cpp" \
			"$root/src/message.cpp" "$root/src/utility.cpp" "$here/host/log_stub.cpp"
		;;
	logging)
		$cxx -I"$here/host/logging-stubs" $flags -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/logging.cpp"
		;;
	call_*)
		python3 "$here/host/extract-function.py" "$root/src/call.cpp" "$work/call.inc"
		$cxx $flags -I"$root/include" -I"$here/host" -DCALL_FROM_MESSAGE_INC="\"$work/call.inc\"" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/utility.cpp"
		;;
	system_config)
		# -idirafter: only headers the host lacks (sys/csr.h, sys/appleapiopts.h) come from XNU
		xnu="-I$root/include -I$root/duct-tape/include -idirafter $root/duct-tape/xnu/bsd"
		$cc -g -O0 -fsanitize=${SANITIZE:-address,undefined} $xnu -c -o "$work/csr.o" "$root/duct-tape/src/csr.c"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/system-config.cpp" "$work/csr.o"
		;;
	process_fork_architecture)
		sh "$here/host/process-ctor-inc.sh" "$root" "$work/process_ctor.inc"
		process_fd_flags=
		if grep -q 'Architecture architecture, FD pipe' "$root/src/process.cpp"; then
			process_fd_flags=-DPROCESS_OWNS_LIFETIME_FD=1
		fi
		$cxx $flags $process_fd_flags -DPROCESS_CTOR_INC="\"$work/process_ctor.inc\"" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/utility.cpp"
		;;
	process_region_lookup)
		"$here/host/extract-static.sh" "$root/src/process.cpp" parseMapsLine procmapQuery procmapProtection > "$work/process_maps.inc"
		"$here/host/extract-static.sh" "$root/src/process.cpp" DarlingServer::Process::_queryRegion DarlingServer::Process::memoryRegionInfo \
			DarlingServer::Process::getNextRegion > "$work/region_lookup.inc"
		grep -h '^static constexpr uintptr_t procmapGateAreaLowest' "$root/src/process.cpp" > "$work/region_consts.inc"
		$cxx $flags -I"$root/src" -DPROCESS_MAPS_INC="\"$work/process_maps.inc\"" \
			-DREGION_CONSTS_INC="\"$work/region_consts.inc\"" -DREGION_LOOKUP_INC="\"$work/region_lookup.inc\"" \
			-o "$work/t" "$here/host/${test}_test.cpp"
		;;
	process_state)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" closeInheritedFds sanitizeProcessState > "$work/process_state.inc"
		$cxx $flags -DPROCESS_STATE_INC="\"$work/process_state.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	prefix_preinit)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" openDirBelowWalk openDirBelow wipeDir darlingPreInit > "$work/prefix_preinit.inc"
		$cxx $flags -DPREFIX_PREINIT_INC="\"$work/prefix_preinit.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		"$work/t" "$work"
		"$work/t" mounts "$work" || [ $? = 77 ]
		$cxx $flags -DPREFIX_PREINIT_NO_OPENAT2 -DPREFIX_PREINIT_INC="\"$work/prefix_preinit.inc\"" -o "$work/t_walk" "$here/host/${test}_test.cpp"
		"$work/t_walk" "$work"
		exit
		;;
	launchd_handshake)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" sendReadyByte readReadyByte > "$work/launchd_handshake.inc"
		$cxx $flags -DLAUNCHD_HANDSHAKE_INC="\"$work/launchd_handshake.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	overlay_usable)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" overlayIsUsable mountOverlayfs showImageDirectoriesInPrefix > "$work/overlay_usable.inc"
		$cxx $flags -DOVERLAY_USABLE_INC="\"$work/overlay_usable.inc\"" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/prefix-setup.cpp"
		;;
	fuse_overlay)
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h"
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" optionPathsArePlain moveOntoPrefix isSameDirectory canRenameBetween \
			bindPrefixParent mountFuseOverlayfs unmountAfterServer > "$work/fuse_overlay.inc"
		$cxx $flags -I"$work" -DFUSE_OVERLAY_INC="\"$work/fuse_overlay.inc\"" -o "$work/t" "$here/host/${test}_test.cpp" \
			"$root/src/prefix-setup.cpp" "$root/src/run-mode.cpp"
		;;
	guest_core_limit)
		"$here/host/extract-static.sh" "$root/src/darlingserver.cpp" guestCoreLimit > "$work/guest_core_limit.inc"
		$cxx $flags -DGUEST_CORE_LIMIT_INC="\"$work/guest_core_limit.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	socket_path_length)
		"$here/host/extract-static.sh" "$root/src/server.cpp" DarlingServer::checkSocketPathLength > "$work/socket_path_length.inc"
		$cxx $flags -DSOCKET_PATH_LENGTH_INC="\"$work/socket_path_length.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	hw_breakpoints)
		$cxx $flags -Wall -Wextra -Werror -I"$root/duct-tape/include" -o "$work/t" \
			"$here/host/${test}_test.cpp" "$root/src/hw-breakpoints.cpp"
		;;
	prefix_setup)
		$cxx $flags -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/prefix-setup.cpp"
		;;
	run_mode)
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h"
		$cxx $flags -I"$work" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/run-mode.cpp"
		;;
	thread_id_lookup)
		grep '^#define THREAD_ID_PROBE_WINDOW ' "$root/src/thread.cpp" > "$work/thread_id_lookup.inc"
		"$here/host/extract-static.sh" "$root/src/thread.cpp" readInnermostNSpid probeThreadByNSID scanThreadByNSID >> "$work/thread_id_lookup.inc"
		$cxx $flags -pthread -DTHREAD_ID_LOOKUP_INC="\"$work/thread_id_lookup.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	thread_discovery)
		"$here/host/extract-static.sh" "$root/src/thread.cpp" findThreadByStackHint > "$work/thread_discovery.inc"
		$cxx $flags -pthread -DTHREAD_DISCOVERY_INC="\"$work/thread_discovery.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	kernel_sync)
		"$here/host/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::kernelSync > "$work/kernel_sync.inc"
		$cxx $flags -Wall -Wextra -Werror -pthread -DKERNEL_SYNC_INC="\"$work/kernel_sync.inc\"" \
			-o "$work/t" "$here/host/kernel_sync_test.cpp"
		;;
	thread_cpu_time)
		$cxx $flags -Wall -Wextra -Werror -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	voucher_ledger)
		"$here/host/extract-static.sh" "$root/duct-tape/src/thread.c" bank_swap_thread_bank_ledger thread_replace_voucher \
			thread_set_mach_voucher thread_set_voucher_name > "$work/voucher_ledger.inc"
		$cxx $flags -Wall -Wextra -Werror -I"$work" -o "$work/t" "$here/host/${test}_test.cpp"
		;;
	uninterruptible_wait)
		"$here/host/uninterruptible-wait-inc.sh" "$root" "$work/defs.inc" "$work/fns.inc"
		$cc -std=gnu11 -g -O0 -Wall -fsanitize="${SANITIZE:-address,undefined}" -fno-sanitize-recover=undefined \
			-DUNINTERRUPTIBLE_WAIT_DEFS_INC="\"$work/defs.inc\"" -DUNINTERRUPTIBLE_WAIT_FNS_INC="\"$work/fns.inc\"" \
			-o "$work/t" "$here/host/uninterruptible_wait_test.c"
		;;
	microthread_migration)
		sh "$here/host/microthread-inc.sh" "$root" "$work/microthread.inc"
		# Optimized ucontext migration is the contract; ASan requires a different fiber protocol.
		$cxx -std=c++17 -O2 -g -pthread -DMICROTHREAD_INC="\"$work/microthread.inc\"" \
			-o "$work/t" "$here/host/${test}_test.cpp"
		;;
	thread_death)
		sh "$here/host/microthread-inc.sh" "$root" "$work/microthread.inc"
		sh "$here/host/extract-static.sh" "$root/src/thread.cpp" DarlingServer::Thread::resume \
			DarlingServer::Thread::notifyDead DarlingServer::Thread::_scheduleRelease >> "$work/microthread.inc"
		$cxx -std=c++17 -O2 -g -pthread -DMICROTHREAD_INC="\"$work/microthread.inc\"" \
			-o "$work/t" "$here/host/${test}_test.cpp"
		;;
	blocking_offload)
		sh "$here/host/microthread-inc.sh" "$root" "$work/microthread.inc"
		sh "$here/host/extract-static.sh" "$root/src/thread.cpp" blockingWorkQueue \
			DarlingServer::Thread::runBlocking DarlingServer::Thread::resume >> "$work/microthread.inc"
		echo "#define LIBEXEC_PATH \"/usr/local/libexec/darling\"" > "$work/darling-config.h"
		# no sanitizers, as for microthread_migration; BENCH="<seconds> [calls]" also runs the benchmark
		$cxx -std=c++17 -O2 -g -pthread -I"$root/internal-include" -I"$work" -DDSERVER_SINGLE_THREADED=${SINGLE_THREADED:-1} \
			-DMICROTHREAD_INC="\"$work/microthread.inc\"" -o "$work/t" "$here/host/${test}_test.cpp"
		"$work/t" ${BENCH:+bench $BENCH}
		exit
		;;
	iosurface_registry)
		$cxx $flags -I"$root/include" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/iosurface.cpp"
		;;
	platform_identity)
		$cxx $flags -I"$root/include" -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/platform-identity.cpp" -lcrypto
		;;
	codesign)
		# -idirafter: only <kern/cs_blobs.h> comes from XNU
		$cc -std=gnu11 -g -O0 -fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined \
			-I"$root/include" -idirafter "$root/duct-tape/xnu/osfmk" $(pkg-config --cflags libxml-2.0) -o "$work/t" \
			"$here/host/${test}_test.c" "$root/src/codesign/dc_codesign.c" "$root/src/codesign/dc_entitlements.c" \
			-lcrypto $(pkg-config --libs libxml-2.0)
		arg=$here/fixtures/codesign
		;;
	code_signing)
		# src/code-signing.cpp and src/trust-store.cpp with the parser and duct-tape/src/csr.c, compiled
		# unchanged; only <kern/cs_blobs.h> and <sys/csr.h> come from XNU. The trust store that
		# tools/dc-trustcache.py writes is checked too when python3 and openssl are there.
		xnu="-I$root/include -I$root/duct-tape/include -idirafter $root/duct-tape/xnu/osfmk -idirafter $root/duct-tape/xnu/bsd"
		san="-fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_codesign.c" -o "$work/dc_codesign.o"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_entitlements.c" -o "$work/dc_entitlements.o"
		$cc -g -O0 $san $xnu -c "$root/duct-tape/src/csr.c" -o "$work/csr.o"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/code-signing.cpp" "$root/src/trust-store.cpp" \
			"$work/dc_codesign.o" "$work/dc_entitlements.o" "$work/csr.o" -lcrypto $(pkg-config --libs libxml-2.0)
		mkdir "$work/data"
		set -- "$here/fixtures/codesign" "$work/data"
		if command -v python3 >/dev/null && command -v openssl >/dev/null; then
			tool=$root/tools/dc-trustcache.py
			python3 "$tool" genkey "$work/tool.key" >/dev/null
			python3 "$tool" add "$work/tool-store" 1e010f88a0f10df1da428fb53fad98a1637453ba --key "$work/tool.key" >/dev/null
			python3 "$tool" add "$work/tool-store" c3e41403df5753a157520767cbf90e56d9ffa33f --key "$work/tool.key" >/dev/null
			python3 "$tool" verify "$work/tool-store" --pub "$work/tool.pub" >/dev/null
			set -- "$@" "$work/tool-store" "$work/tool.pub"
		fi
		"$work/t" "$@"
		exit
		;;
	launch_category)
		xnu="-I$root/include -I$root/duct-tape/include -idirafter $root/duct-tape/xnu/osfmk -idirafter $root/duct-tape/xnu/bsd"
		san="-fsanitize=${SANITIZE:-address,undefined} -fno-sanitize-recover=undefined"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_codesign.c" -o "$work/dc_codesign.o"
		$cc -std=gnu11 -g -O0 $san $xnu $(pkg-config --cflags libxml-2.0) -c "$root/src/codesign/dc_entitlements.c" -o "$work/dc_entitlements.o"
		$cc -g -O0 $san $xnu -c "$root/duct-tape/src/csr.c" -o "$work/csr.o"
		objects="$work/dc_codesign.o $work/dc_entitlements.o $work/csr.o -lcrypto $(pkg-config --libs libxml-2.0)"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$root/src/code-signing.cpp" $objects
		"$work/t" forged "$work/root.pem"
		# the second build finds its root next to the copied source file
		mkdir -p "$work/test-root/codesign"
		{ echo 'static constexpr char appleSigningRoots[] = R"PEM('; sed '/END CERTIFICATE/q' "$work/root.pem"; echo ')PEM";'; } \
			> "$work/test-root/codesign/apple-signing-roots.inc"
		cp "$root/src/code-signing.cpp" "$work/test-root/"
		$cxx $flags $xnu -o "$work/t" "$here/host/${test}_test.cpp" "$work/test-root/code-signing.cpp" $objects
		"$work/t" trusted "$work/root.pem"
		exit
		;;
	*)
		echo "unknown test: $test" >&2
		exit 2
		;;
esac
"$work/t" "$arg"
