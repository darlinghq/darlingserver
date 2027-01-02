# Host unit tests (tests/host), built with darlingserver and run by `ctest`. Nothing here is
# installed. tests/run-host.sh and tests/run-*.sh build the same programs by hand, with sanitizers,
# and can run them against another source tree.

set(host ${CMAKE_CURRENT_SOURCE_DIR}/host)
set(root ${CMAKE_CURRENT_SOURCE_DIR}/..)
set(gen ${CMAKE_CURRENT_BINARY_DIR}/generated)

# dserver_host_test(<topic> [TEMP_DIR] SOURCES <file>...)
# builds dserver_<topic>_test and registers it as darlingserver_<topic>;
# TEMP_DIR passes a new private directory as the program's argument
function(dserver_host_test topic)
	cmake_parse_arguments(TEST "TEMP_DIR" "" "SOURCES" ${ARGN})
	add_executable(dserver_${topic}_test ${TEST_SOURCES})
	target_compile_options(dserver_${topic}_test PRIVATE -pthread $<$<COMPILE_LANGUAGE:CXX>:-std=c++17>)
	target_link_options(dserver_${topic}_test PRIVATE -pthread)
	if (TEST_TEMP_DIR)
		add_test(NAME darlingserver_${topic} COMMAND ${host}/with-temp-dir.sh $<TARGET_FILE:dserver_${topic}_test>)
	else()
		add_test(NAME darlingserver_${topic} COMMAND dserver_${topic}_test)
	endif()
endfunction()

# tests that compile the real source files unchanged

foreach(topic message_recv message_recv_reuse message_send message_send_stall message_send_drop message_direct_send message_credentials)
	dserver_host_test(${topic} TEMP_DIR SOURCES ${host}/${topic}_test.cpp ${root}/src/message.cpp ${host}/log_stub.cpp)
endforeach()

dserver_host_test(workqueue_inline SOURCES ${host}/workqueue_inline_test.cpp)

dserver_host_test(abandoned_receives SOURCES ${host}/abandoned_receives_test.c ${gen}/abandoned_receives.inc)
target_include_directories(dserver_abandoned_receives_test PRIVATE ${gen})

dserver_host_test(stack_pool SOURCES ${host}/stack_pool_test.cpp ${root}/src/stack-pool.cpp)
if (DSERVER_ASAN OR DSERVER_UBSAN)
	target_compile_options(dserver_stack_pool_test PRIVATE -fsanitize=${dserver_sanitizers})
	target_link_options(dserver_stack_pool_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
set_tests_properties(darlingserver_stack_pool PROPERTIES TIMEOUT 20)

dserver_host_test(registry SOURCES ${host}/registry_test.cpp)
target_include_directories(dserver_registry_test BEFORE PRIVATE ${host}/registry-stubs)
set_tests_properties(darlingserver_registry PROPERTIES TIMEOUT 20)

dserver_host_test(logging TEMP_DIR SOURCES ${host}/logging_test.cpp ${root}/src/logging.cpp)
# stand-in server, process and thread headers, ahead of the real ones
target_include_directories(dserver_logging_test BEFORE PRIVATE ${host}/logging-stubs)
set_tests_properties(darlingserver_logging PROPERTIES TIMEOUT 15)

dserver_host_test(system_config SOURCES ${host}/system_config_test.cpp ${root}/src/system-config.cpp ${root}/duct-tape/src/csr.c)
target_include_directories(dserver_system_config_test PRIVATE ${root}/duct-tape/include)
# only the headers the host lacks (sys/csr.h, sys/appleapiopts.h) come from XNU
target_compile_options(dserver_system_config_test PRIVATE -idirafter ${root}/duct-tape/xnu/bsd)

dserver_host_test(platform_identity TEMP_DIR SOURCES ${host}/platform_identity_test.cpp ${root}/src/platform-identity.cpp)
if (NOT OPENSSL_INCLUDE_DIR STREQUAL "/usr/include")
	target_include_directories(dserver_platform_identity_test PRIVATE ${OPENSSL_INCLUDE_DIR})
endif()
target_link_libraries(dserver_platform_identity_test PRIVATE ${OPENSSL_CRYPTO_LIBRARY})

# the IOSurface service's surfaces, holds and descriptors
dserver_host_test(iosurface_registry SOURCES ${host}/iosurface_registry_test.cpp ${root}/src/iosurface.cpp)

# NECP client evaluation against a made-up network
dserver_host_test(necp_evaluator SOURCES ${host}/necp_evaluator_test.cpp ${root}/src/necp-evaluator.cpp)

# root-mode prefix setup helpers; run as an ordinary user in a private directory
dserver_host_test(prefix_setup TEMP_DIR SOURCES ${host}/prefix_setup_test.cpp ${root}/src/prefix-setup.cpp)

# the run mode decision (root, user namespace, no privileges) and the libexec override rule
dserver_host_test(run_mode SOURCES ${host}/run_mode_test.cpp ${root}/src/run-mode.cpp)

# the job that has shared cache translations made; includes the source file
dserver_host_test(translation_job TEMP_DIR SOURCES ${host}/translation_job_test.cpp)
target_include_directories(dserver_translation_job_test PRIVATE ${root}/internal-include)
set_tests_properties(darlingserver_translation_job PROPERTIES TIMEOUT 120)

# tests that compile real functions cut out of a source file

add_custom_command(
	OUTPUT ${gen}/call.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND python3 ${host}/extract-function.py ${root}/src/call.cpp ${gen}/call.inc
	DEPENDS ${host}/extract-function.py ${root}/src/call.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/arg_parse.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/arg_parse.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp parseNumericArgument parseIdArgument dropIdsMatch dropTookEffect
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/abandoned_receives.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/abandoned_receives.inc
		${host}/extract-static.sh ${root}/duct-tape/xnu/osfmk/ipc/mach_msg.c
		dtape_abandon_held_receive dtape_map_forget_abandoned_receives dtape_destroy_abandoned_receives
		dtape_hold_receive dtape_take_held_receive
	DEPENDS ${host}/extract-static.sh ${root}/duct-tape/xnu/osfmk/ipc/mach_msg.c
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_state.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_state.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp closeInheritedFds sanitizeProcessState
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/prefix_preinit.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/prefix_preinit.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp openDirBelowWalk openDirBelow wipeDir darlingPreInit
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/guest_core_limit.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/guest_core_limit.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp guestCoreLimit
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/cpu_ticks.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/cpu_ticks.inc
		${host}/extract-static.sh ${root}/duct-tape/src/processor.c parse_stat_number parse_cpu_stat_line
			read_cpu_stat_ticks cpu_load_ticks_from_stat
	DEPENDS ${host}/extract-static.sh ${root}/duct-tape/src/processor.c
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/socket_path_length.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/socket_path_length.inc
		${host}/extract-static.sh ${root}/src/server.cpp DarlingServer::checkSocketPathLength
	DEPENDS ${host}/extract-static.sh ${root}/src/server.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/launchd_handshake.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/launchd_handshake.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp sendReadyByte readReadyByte
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/overlay_usable.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/overlay_usable.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp overlayIsUsable mountOverlayfs showImageDirectoriesInPrefix
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/fuse_overlay.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/fuse_overlay.inc
		${host}/extract-static.sh ${root}/src/darlingserver.cpp optionPathsArePlain moveOntoPrefix isSameDirectory canRenameBetween bindPrefixParent mountFuseOverlayfs unmountAfterServer
	DEPENDS ${host}/extract-static.sh ${root}/src/darlingserver.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/thread_discovery.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/thread_discovery.inc
		${host}/extract-static.sh ${root}/src/thread.cpp findThreadByStackHint
	DEPENDS ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/kernel_sync.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/kernel_sync.inc
		${host}/extract-static.sh ${root}/src/thread.cpp DarlingServer::Thread::kernelSync
	DEPENDS ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/voucher_ledger.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/voucher_ledger.inc
		${host}/extract-static.sh ${root}/duct-tape/src/thread.c bank_swap_thread_bank_ledger thread_replace_voucher thread_set_mach_voucher thread_set_voucher_name
	DEPENDS ${host}/extract-static.sh ${root}/duct-tape/src/thread.c
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/uninterruptible_wait_defs.inc ${gen}/uninterruptible_wait_fns.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND ${host}/uninterruptible-wait-inc.sh ${root} ${gen}/uninterruptible_wait_defs.inc ${gen}/uninterruptible_wait_fns.inc
	DEPENDS ${host}/uninterruptible-wait-inc.sh ${host}/extract-static.sh ${root}/duct-tape/src/thread.c ${root}/duct-tape/src/locks.c
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/monitor_registration.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/monitor-registration-inc.sh ${root} ${gen}/monitor_registration.inc
	DEPENDS ${host}/monitor-registration-inc.sh ${host}/extract-static.sh ${root}/src/server.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/kqchan_send.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/kqchan-send-inc.sh ${root} ${gen}/kqchan_send.inc
	DEPENDS ${host}/kqchan-send-inc.sh ${host}/extract-static.sh ${root}/src/kqchan.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_ctor.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/process-ctor-inc.sh ${root} ${gen}/process_ctor.inc
	DEPENDS ${host}/process-ctor-inc.sh ${root}/src/process.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/vchroot/process.inc ${gen}/vchroot/call.inc ${gen}/vchroot/destructor.inc ${gen}/vchroot/include/darlingserver/rpc.h
	COMMAND sh ${host}/vchroot-inc.sh ${root} ${gen}/vchroot
	DEPENDS ${host}/vchroot-inc.sh ${host}/extract-static.sh ${root}/src/process.cpp ${root}/src/call.cpp
		${root}/scripts/generate-rpc-wrappers.py
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/microthread.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh ${host}/microthread-inc.sh ${root} ${gen}/microthread.inc
	DEPENDS ${host}/microthread-inc.sh ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/thread_death.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "sh \"$0\" \"$1\" \"$2\" && sh \"$3\" \"$1/src/thread.cpp\" DarlingServer::Thread::resume DarlingServer::Thread::notifyDead DarlingServer::Thread::_scheduleRelease >> \"$2\""
		${host}/microthread-inc.sh ${root} ${gen}/thread_death.inc ${host}/extract-static.sh
	DEPENDS ${host}/microthread-inc.sh ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/blocking_offload.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "sh \"$0\" \"$1\" \"$2\" && sh \"$3\" \"$1/src/thread.cpp\" blockingWorkQueue DarlingServer::Thread::runBlocking DarlingServer::Thread::resume >> \"$2\""
		${host}/microthread-inc.sh ${root} ${gen}/blocking_offload.inc ${host}/extract-static.sh
	DEPENDS ${host}/microthread-inc.sh ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/process_maps.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_maps.inc
		${host}/extract-static.sh ${root}/src/process.cpp parseMapsLine procmapQuery procmapProtection
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/pthread_cancel_defs.inc ${gen}/pthread_cancel_fns.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND ${host}/pthread-cancel-inc.sh ${root} ${gen}/pthread_cancel_defs.inc ${gen}/pthread_cancel_fns.inc
	DEPENDS ${host}/pthread-cancel-inc.sh ${root}/duct-tape/src/psynch.c ${root}/duct-tape/src/thread.c
	VERBATIM
)
add_custom_command(
	OUTPUT ${gen}/exception_codes.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND ${host}/exception-codes-inc.sh ${root} ${gen}/exception_codes.inc ${CMAKE_SYSTEM_PROCESSOR}
	DEPENDS ${host}/exception-codes-inc.sh ${root}/duct-tape/src/thread.c
	VERBATIM
)
# the generated client code, built against socket-backed hooks (tests/host/rpc_hooks.h)
add_custom_command(
	OUTPUT
		${gen}/rpc/include/darlingserver/rpc.h
		${gen}/rpc/internal-include/darlingserver/rpc.internal.h
		${gen}/rpc/src/rpc.c
	COMMAND
		${root}/scripts/generate-rpc-wrappers.py
		${gen}/rpc/include/darlingserver/rpc.h
		${gen}/rpc/internal-include/darlingserver/rpc.internal.h
		${gen}/rpc/src/rpc.c
		\"rpc_hooks.h\"
	DEPENDS ${root}/scripts/generate-rpc-wrappers.py
	VERBATIM
)
# one target per generated file, so that the tests sharing it do not generate it concurrently
add_custom_target(dserver_test_call_inc DEPENDS ${gen}/call.inc)

foreach(topic call_peer_uid call_pid_order call_push_reply_pipe call_thread_owner call_fork_checkin call_sigprocess_legacy call_refused_pending)
	dserver_host_test(${topic} SOURCES ${host}/${topic}_test.cpp ${root}/src/utility.cpp)
	target_include_directories(dserver_${topic}_test PRIVATE ${host})
	target_compile_definitions(dserver_${topic}_test PRIVATE CALL_FROM_MESSAGE_INC="${gen}/call.inc")
	add_dependencies(dserver_${topic}_test dserver_test_call_inc)
endforeach()

dserver_host_test(arg_parse SOURCES ${host}/arg_parse_test.cpp ${gen}/arg_parse.inc)
target_compile_definitions(dserver_arg_parse_test PRIVATE ARG_PARSE_INC="${gen}/arg_parse.inc")

dserver_host_test(process_fork_architecture SOURCES ${host}/process_fork_architecture_test.cpp ${gen}/process_ctor.inc ${root}/src/utility.cpp)
target_compile_definitions(dserver_process_fork_architecture_test PRIVATE PROCESS_CTOR_INC="${gen}/process_ctor.inc" PROCESS_OWNS_LIFETIME_FD=1)

add_custom_command(
	OUTPUT ${gen}/process_memory.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "\"$@\" > \"$0\"" ${gen}/process_memory.inc
		${host}/extract-static.sh ${root}/src/process.cpp DarlingServer::Process::_readOrWriteMemory DarlingServer::Process::readMemory DarlingServer::Process::writeMemory
	DEPENDS ${host}/extract-static.sh ${root}/src/process.cpp
	VERBATIM
)
dserver_host_test(process_memory_transfer SOURCES ${host}/process_memory_transfer_test.cpp ${gen}/process_memory.inc)
target_compile_definitions(dserver_process_memory_transfer_test PRIVATE PROCESS_MEMORY_INC="${gen}/process_memory.inc")

dserver_host_test(vchroot TEMP_DIR SOURCES ${host}/vchroot_test.cpp ${gen}/vchroot/process.inc ${gen}/vchroot/call.inc
	${gen}/vchroot/destructor.inc ${gen}/vchroot/include/darlingserver/rpc.h)
target_include_directories(dserver_vchroot_test BEFORE PRIVATE ${gen}/vchroot/include)
target_compile_definitions(dserver_vchroot_test PRIVATE VCHROOT_PROCESS_INC="${gen}/vchroot/process.inc"
	VCHROOT_CALL_INC="${gen}/vchroot/call.inc" VCHROOT_DESTRUCTOR_INC="${gen}/vchroot/destructor.inc"
	VCHROOT_UTILITY_SOURCE="${root}/src/utility.cpp")
if (DSERVER_ASAN OR DSERVER_UBSAN)
	target_compile_options(dserver_vchroot_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-sanitize-recover=undefined)
	target_link_options(dserver_vchroot_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
set_tests_properties(darlingserver_vchroot PROPERTIES TIMEOUT 25 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

dserver_host_test(process_state TEMP_DIR SOURCES ${host}/process_state_test.cpp ${gen}/process_state.inc)
target_compile_definitions(dserver_process_state_test PRIVATE PROCESS_STATE_INC="${gen}/process_state.inc")

add_custom_target(dserver_prefix_preinit_inc DEPENDS ${gen}/prefix_preinit.inc)
dserver_host_test(prefix_preinit TEMP_DIR SOURCES ${host}/prefix_preinit_test.cpp ${gen}/prefix_preinit.inc)
target_compile_definitions(dserver_prefix_preinit_test PRIVATE PREFIX_PREINIT_INC="${gen}/prefix_preinit.inc")
add_dependencies(dserver_prefix_preinit_test dserver_prefix_preinit_inc)
add_test(NAME darlingserver_prefix_preinit_mounts
	COMMAND ${host}/with-temp-dir.sh $<TARGET_FILE:dserver_prefix_preinit_test> mounts)
# 77 without unprivileged user namespaces
set_tests_properties(darlingserver_prefix_preinit_mounts PROPERTIES SKIP_RETURN_CODE 77)
# the same cut without SYS_openat2, so every open runs through the openat walk (no mounts run: it does not refuse them)
dserver_host_test(prefix_preinit_walk TEMP_DIR SOURCES ${host}/prefix_preinit_test.cpp ${gen}/prefix_preinit.inc)
target_compile_definitions(dserver_prefix_preinit_walk_test PRIVATE PREFIX_PREINIT_INC="${gen}/prefix_preinit.inc" PREFIX_PREINIT_NO_OPENAT2)
add_dependencies(dserver_prefix_preinit_walk_test dserver_prefix_preinit_inc)

dserver_host_test(launchd_handshake SOURCES ${host}/launchd_handshake_test.cpp ${gen}/launchd_handshake.inc)
target_compile_definitions(dserver_launchd_handshake_test PRIVATE LAUNCHD_HANDSHAKE_INC="${gen}/launchd_handshake.inc")

dserver_host_test(overlay_usable TEMP_DIR SOURCES ${host}/overlay_usable_test.cpp ${gen}/overlay_usable.inc ${root}/src/prefix-setup.cpp)
target_compile_definitions(dserver_overlay_usable_test PRIVATE OVERLAY_USABLE_INC="${gen}/overlay_usable.inc")
# skipped without fuse-overlayfs
dserver_host_test(fuse_overlay TEMP_DIR SOURCES ${host}/fuse_overlay_test.cpp ${gen}/fuse_overlay.inc ${root}/src/prefix-setup.cpp ${root}/src/run-mode.cpp)
target_compile_definitions(dserver_fuse_overlay_test PRIVATE FUSE_OVERLAY_INC="${gen}/fuse_overlay.inc")
set_tests_properties(darlingserver_fuse_overlay PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)
dserver_host_test(guest_core_limit SOURCES ${host}/guest_core_limit_test.cpp ${gen}/guest_core_limit.inc)
target_compile_definitions(dserver_guest_core_limit_test PRIVATE GUEST_CORE_LIMIT_INC="${gen}/guest_core_limit.inc")
dserver_host_test(cpu_ticks SOURCES ${host}/cpu_ticks_test.c ${gen}/cpu_ticks.inc)
target_compile_definitions(dserver_cpu_ticks_test PRIVATE CPU_TICKS_INC="${gen}/cpu_ticks.inc")

dserver_host_test(socket_path_length TEMP_DIR SOURCES ${host}/socket_path_length_test.cpp ${gen}/socket_path_length.inc)
target_compile_definitions(dserver_socket_path_length_test PRIVATE SOCKET_PATH_LENGTH_INC="${gen}/socket_path_length.inc")

dserver_host_test(thread_discovery SOURCES ${host}/thread_discovery_test.cpp ${gen}/thread_discovery.inc)
target_compile_definitions(dserver_thread_discovery_test PRIVATE THREAD_DISCOVERY_INC="${gen}/thread_discovery.inc")

add_custom_command(
	OUTPUT ${gen}/thread_id_lookup.inc
	COMMAND ${CMAKE_COMMAND} -E make_directory ${gen}
	COMMAND sh -c "grep '^#define THREAD_ID_PROBE_WINDOW ' \"$1\" > \"$0\" && \"$2\" \"$1\" readInnermostNSpid probeThreadByNSID scanThreadByNSID >> \"$0\""
		${gen}/thread_id_lookup.inc ${root}/src/thread.cpp ${host}/extract-static.sh
	DEPENDS ${host}/extract-static.sh ${root}/src/thread.cpp
	VERBATIM
)
dserver_host_test(thread_id_lookup SOURCES ${host}/thread_id_lookup_test.cpp ${gen}/thread_id_lookup.inc)
target_compile_definitions(dserver_thread_id_lookup_test PRIVATE THREAD_ID_LOOKUP_INC="${gen}/thread_id_lookup.inc")
set_tests_properties(darlingserver_thread_id_lookup PROPERTIES TIMEOUT 20)

dserver_host_test(kernel_sync SOURCES ${host}/kernel_sync_test.cpp ${gen}/kernel_sync.inc)
target_compile_definitions(dserver_kernel_sync_test PRIVATE KERNEL_SYNC_INC="${gen}/kernel_sync.inc")
set_tests_properties(darlingserver_kernel_sync PROPERTIES TIMEOUT 10)

dserver_host_test(voucher_ledger SOURCES ${host}/voucher_ledger_test.cpp ${gen}/voucher_ledger.inc)
target_include_directories(dserver_voucher_ledger_test PRIVATE ${gen})

dserver_host_test(thread_cpu_time SOURCES ${host}/thread_cpu_time_test.cpp)
target_include_directories(dserver_thread_cpu_time_test PRIVATE ${root}/internal-include)
set_tests_properties(darlingserver_thread_cpu_time PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)

dserver_host_test(uninterruptible_wait SOURCES ${host}/uninterruptible_wait_test.c ${gen}/uninterruptible_wait_defs.inc ${gen}/uninterruptible_wait_fns.inc)
target_compile_options(dserver_uninterruptible_wait_test PRIVATE -std=gnu11)
target_compile_definitions(dserver_uninterruptible_wait_test PRIVATE
	UNINTERRUPTIBLE_WAIT_DEFS_INC="${gen}/uninterruptible_wait_defs.inc"
	UNINTERRUPTIBLE_WAIT_FNS_INC="${gen}/uninterruptible_wait_fns.inc"
)

# two tests include it: without a target of its own, a parallel make runs its rule for both at the same time
add_custom_target(dserver_monitor_registration_inc DEPENDS ${gen}/monitor_registration.inc)
dserver_host_test(monitor_registration SOURCES ${host}/monitor_registration_test.cpp ${gen}/monitor_registration.inc ${root}/src/utility.cpp)
add_dependencies(dserver_monitor_registration_test dserver_monitor_registration_inc)
target_compile_definitions(dserver_monitor_registration_test PRIVATE MONITOR_REGISTRATION_INC="${gen}/monitor_registration.inc")
if (DSERVER_ASAN OR DSERVER_UBSAN)
	target_compile_options(dserver_monitor_registration_test PRIVATE -fsanitize=${dserver_sanitizers} -fno-sanitize-recover=undefined)
	target_link_options(dserver_monitor_registration_test PRIVATE -fsanitize=${dserver_sanitizers})
endif()
set_tests_properties(darlingserver_monitor_registration PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL|BLOCKED")

dserver_host_test(microthread_migration SOURCES ${host}/microthread_migration_test.cpp ${gen}/microthread.inc)
target_compile_options(dserver_microthread_migration_test PRIVATE -O2)
target_compile_definitions(dserver_microthread_migration_test PRIVATE MICROTHREAD_INC="${gen}/microthread.inc")

dserver_host_test(blocking_offload SOURCES ${host}/blocking_offload_test.cpp ${gen}/blocking_offload.inc)
target_compile_options(dserver_blocking_offload_test PRIVATE -O2)
target_compile_definitions(dserver_blocking_offload_test PRIVATE MICROTHREAD_INC="${gen}/blocking_offload.inc")

dserver_host_test(thread_death SOURCES ${host}/thread_death_test.cpp ${gen}/thread_death.inc)
target_compile_options(dserver_thread_death_test PRIVATE -O2)
target_compile_definitions(dserver_thread_death_test PRIVATE MICROTHREAD_INC="${gen}/thread_death.inc")

dserver_host_test(process_maps SOURCES ${host}/process_maps_test.cpp ${gen}/process_maps.inc)
target_include_directories(dserver_process_maps_test PRIVATE ${root}/src)
# a kqchan's outbox is retried on a timer after ENOBUFS or ENOMEM
dserver_host_test(kqchan_send_stall SOURCES ${host}/kqchan_send_stall_test.cpp ${gen}/monitor_registration.inc ${gen}/kqchan_send.inc
	${root}/src/message.cpp ${root}/src/utility.cpp ${host}/log_stub.cpp)
add_dependencies(dserver_kqchan_send_stall_test dserver_monitor_registration_inc)
target_include_directories(dserver_kqchan_send_stall_test BEFORE PRIVATE ${host}/kqchan-stubs)
target_compile_definitions(dserver_kqchan_send_stall_test PRIVATE
	MONITOR_REGISTRATION_INC="${gen}/monitor_registration.inc"
	KQCHAN_SEND_INC="${gen}/kqchan_send.inc"
)
set_tests_properties(darlingserver_kqchan_send_stall PROPERTIES TIMEOUT 30 FAIL_REGULAR_EXPRESSION "FAIL")

target_compile_definitions(dserver_process_maps_test PRIVATE PROCESS_MAPS_INC="${gen}/process_maps.inc")

dserver_host_test(pthread_cancel SOURCES ${host}/pthread_cancel_test.c ${gen}/pthread_cancel_defs.inc ${gen}/pthread_cancel_fns.inc)
target_compile_options(dserver_pthread_cancel_test PRIVATE -std=gnu11)
target_compile_definitions(dserver_pthread_cancel_test PRIVATE
	PTHREAD_CANCEL_DEFS_INC="${gen}/pthread_cancel_defs.inc"
	PTHREAD_CANCEL_FNS_INC="${gen}/pthread_cancel_fns.inc"
)

dserver_host_test(exception_codes SOURCES ${host}/exception_codes_test.c ${gen}/exception_codes.inc ${root}/duct-tape/src/arm64-step.c)
target_compile_options(dserver_exception_codes_test PRIVATE -std=gnu11)
target_compile_definitions(dserver_exception_codes_test PRIVATE EXCEPTION_CODES_INC="${gen}/exception_codes.inc")
target_include_directories(dserver_exception_codes_test PRIVATE ${root}/duct-tape/include ${root}/duct-tape/internal-include)

# the A64 successor-PC decoder used to single-step arm64 threads
dserver_host_test(arm64_step SOURCES ${host}/arm64_step_test.c ${root}/duct-tape/src/arm64-step.c)
target_compile_options(dserver_arm64_step_test PRIVATE -std=gnu11)
target_include_directories(dserver_arm64_step_test PRIVATE ${root}/duct-tape/internal-include)

# the perf events behind the x86 debug registers
dserver_host_test(hw_breakpoints SOURCES ${host}/hw_breakpoints_test.cpp ${root}/src/hw-breakpoints.cpp)
target_include_directories(dserver_hw_breakpoints_test PRIVATE ${root}/duct-tape/include)
set_tests_properties(darlingserver_hw_breakpoints PROPERTIES TIMEOUT 20)

dserver_host_test(rpc_reply_fd SOURCES ${host}/rpc_reply_fd_test.c ${gen}/rpc/src/rpc.c)
# rpc.c is included by the test rather than compiled on its own
set_source_files_properties(${gen}/rpc/src/rpc.c PROPERTIES HEADER_FILE_ONLY TRUE)
target_include_directories(dserver_rpc_reply_fd_test BEFORE PRIVATE ${gen}/rpc/include ${gen}/rpc/internal-include ${host})
target_compile_options(dserver_rpc_reply_fd_test PRIVATE -std=gnu11 -w -Werror=int-conversion)
target_compile_definitions(dserver_rpc_reply_fd_test PRIVATE RPC_GENERATED_SOURCE="${gen}/rpc/src/rpc.c")

dserver_host_test(rpc_ring SOURCES ${host}/rpc_ring_test.c ${root}/rpc/rpc-ring-memory.c)
target_compile_options(dserver_rpc_ring_test PRIVATE -std=gnu11)
# the two processes wait for each other with sched_yield(), which takes a long time per turn on a busy machine
set_tests_properties(darlingserver_rpc_ring PROPERTIES TIMEOUT 300)
