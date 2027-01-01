/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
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

#include <cstdint>
#include <algorithm>
#include <darlingserver/server.hpp>
#include <sys/socket.h>
#include <stdexcept>
#include <errno.h>
#include <cstring>
#include <unistd.h>
#include <sys/un.h>
#include <sys/epoll.h>
#include <fcntl.h>
#include <system_error>
#include <thread>
#include <array>
#include <darlingserver/registry.hpp>
#include <sys/eventfd.h>
#include <sstream>
#include <darlingserver/duct-tape.h>
#include <sys/timerfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <signal.h>

#include <darlingserver/logging.hpp>
#include <darlingserver/code-signing.hpp>
#include <darlingserver/system-config.hpp>

static DarlingServer::Server* sharedInstancePointer = nullptr;
static DarlingServer::Log serverLog("server");
static DarlingServer::Log codeSigningLog("codesign");

struct DTapeHooks {
	static void dtape_hook_thread_suspend(void* thread_context, dtape_thread_continuation_callback_f continuationCallback, void* continuationContext, libsimple_lock_t* unlockMe) {
		if (auto thread = DarlingServer::Thread::currentThread()) {
			if (auto fakeThread = thread->impersonatingThread()) {
				if (thread_context == fakeThread.get()) {
					return dtape_hook_thread_suspend(thread.get(), continuationCallback, continuationContext, unlockMe);
				}
			}
		}
		if (continuationCallback) {
			static_cast<DarlingServer::Thread*>(thread_context)->suspend([=]() {
				continuationCallback(continuationContext);
			}, unlockMe);
		} else {
			static_cast<DarlingServer::Thread*>(thread_context)->suspend(nullptr, unlockMe);
		}
	};

	static void dtape_hook_thread_resume(void* thread_context) {
		static_cast<DarlingServer::Thread*>(thread_context)->resume();
	};

	static dtape_task_t* dtape_hook_current_task(void) {
		auto thread = DarlingServer::Thread::currentThread();
		if (!thread) {
			return NULL;
		}
		if (auto fakeThread = thread->impersonatingThread()) {
			thread = fakeThread;
		}
		auto process = thread->process();
		if (!process) {
			return NULL;
		}
		return process->_dtapeTask;
	};

	static dtape_thread_t* dtape_hook_current_thread(void) {
		auto thread = DarlingServer::Thread::currentThread();
		if (!thread) {
			return NULL;
		}
		if (auto fakeThread = thread->impersonatingThread()) {
			thread = fakeThread;
		}
		return thread->_dtapeThread;
	};

	static void dtape_hook_timer_arm(uint64_t deadline_ns, bool override) {
		auto& server = DarlingServer::Server::sharedInstance();

		if (deadline_ns == UINT64_MAX) {
			deadline_ns = 0;
		}

		struct itimerspec newSpec;
		memset(&newSpec.it_interval, 0, sizeof(newSpec.it_interval));
		newSpec.it_value.tv_sec = deadline_ns / 1000000000ull;
		newSpec.it_value.tv_nsec = deadline_ns % 1000000000ull;

		std::unique_lock lock(server._timerLock);

		if (!override && server._currentTimerDeadline != 0 && deadline_ns >= server._currentTimerDeadline) {
			return;
		}

		server._currentTimerDeadline = deadline_ns;

		if (timerfd_settime(server._timerFD, TFD_TIMER_ABSTIME, &newSpec, NULL) < 0) {
			throw std::system_error(errno, std::generic_category(), "Failed to set timerfd expiration deadline");
		}
	};

	static DarlingServer::Log& dtapeLog() {
		static DarlingServer::Log log("dtape");
		return log;
	};

	static bool dtape_hook_log_enabled(dtape_log_level_t level) {
		switch (level) {
			case dtape_log_level_debug:
				return dtapeLog().enabled(DarlingServer::Log::Type::Debug);
			case dtape_log_level_info:
				return dtapeLog().enabled(DarlingServer::Log::Type::Info);
			case dtape_log_level_warning:
				return dtapeLog().enabled(DarlingServer::Log::Type::Warning);
			case dtape_log_level_error:
			default:
				return dtapeLog().enabled(DarlingServer::Log::Type::Error);
		}
	};

	static void dtape_hook_log(dtape_log_level_t level, const char* message) {
		const auto& log = dtapeLog();
		auto process = DarlingServer::Process::currentProcess();
		auto thread = DarlingServer::Thread::currentThread();
		pid_t pid = process ? process->id() : -1;
		pid_t nspid = process ? process->nsid() : -1;
		pid_t tid = thread ? thread->id() : -1;
		pid_t nstid = thread ? thread->nsid() : -1;
		switch (level) {
			case dtape_log_level_debug:
				log.debug() << pid << "(" << nspid << "):" << tid << "(" << nstid << "): " << message << log.endLog;
				break;
			case dtape_log_level_info:
				log.info() << pid << "(" << nspid << "):" << tid << "(" << nstid << "): " << message << log.endLog;
				break;
			case dtape_log_level_warning:
				log.warning() << pid << "(" << nspid << "):" << tid << "(" << nstid << "): " << message << log.endLog;
				break;
			case dtape_log_level_error:
			default:
				log.error() << pid << "(" << nspid << "):" << tid << "(" << nstid << "): " << message << log.endLog;
				break;
		}
	};

	static void dtape_hook_get_load_info(dtape_load_info_t* load_info) {
		load_info->task_count = DarlingServer::processRegistry().size();
		load_info->thread_count = DarlingServer::threadRegistry().size();
	};

	static void dtape_hook_thread_terminate(void* thread_context) {
		static_cast<DarlingServer::Thread*>(thread_context)->terminate();
	};

	static dtape_thread_t* dtape_hook_thread_create_kernel(void) {
		auto thread = std::make_shared<DarlingServer::Thread>(DarlingServer::Thread::KernelThreadConstructorTag());
		thread->registerWithProcess();
		DarlingServer::threadRegistry().registerEntry(thread, true);
		return thread->_dtapeThread;
	};

	static void dtape_hook_thread_setup(void* thread_context, dtape_thread_continuation_callback_f startupCallback, void* startupCallbackContext) {
		static_cast<DarlingServer::Thread*>(thread_context)->setupKernelThread([=]() {
			startupCallback(startupCallbackContext);
		});
	};

	static void dtape_hook_thread_set_pending_signal(void* thread_context, int pending_signal) {
		static_cast<DarlingServer::Thread*>(thread_context)->setPendingSignal(pending_signal);
	};

	static void dtape_hook_thread_set_pending_call_override(void* thread_context, bool pending_call_override) {
		static_cast<DarlingServer::Thread*>(thread_context)->setPendingCallOverride(pending_call_override);
	};

	static dtape_thread_t* dtape_hook_thread_lookup(int id, bool id_is_nsid, bool retain) {
		auto& registry = DarlingServer::threadRegistry();
		auto maybeThread = (id_is_nsid) ? registry.lookupEntryByNSID(id) : registry.lookupEntryByID(id);
		if (!maybeThread) {
			return nullptr;
		}
		auto thread = *maybeThread;
		if (retain) {
			dtape_thread_retain(thread->_dtapeThread);
		}
		return thread->_dtapeThread;
	};

	static dtape_thread_t* dtape_hook_thread_lookup_eternal(dtape_eternal_id_t eid, bool retain) {
		auto& registry = DarlingServer::threadRegistry();
		auto maybeThread = registry.lookupEntryByEternalID(eid);
		if (!maybeThread) {
			return nullptr;
		}
		auto thread = *maybeThread;
		if (retain) {
			dtape_thread_retain(thread->_dtapeThread);
		}
		return thread->_dtapeThread;
	};

	static dtape_thread_state_t dtape_hook_thread_get_state(void* thread_context) {
		return static_cast<dtape_thread_state_t>(static_cast<DarlingServer::Thread*>(thread_context)->getRunState());
	};

	static bool dtape_hook_thread_get_stats(void* thread_context, uint64_t* user_time_ns, uint64_t* system_time_ns) {
		return static_cast<DarlingServer::Thread*>(thread_context)->getStats(*user_time_ns, *system_time_ns);
	};

	static bool dtape_hook_thread_get_cpu_time(void* thread_context, uint64_t* time_ns) {
		return static_cast<DarlingServer::Thread*>(thread_context)->getCpuTime(*time_ns);
	};

	static int dtape_hook_thread_send_signal(void* thread_context, int signal) {
		try {
			static_cast<DarlingServer::Thread*>(thread_context)->sendSignal(signal);
			return 0;
		} catch (std::system_error e) {
			return -e.code().value();
		}
	};

	static void dtape_hook_thread_context_dispose(void* thread_context) {
		static_cast<DarlingServer::Thread*>(thread_context)->_dispose();
	};

	static dtape_eternal_id_t dtape_hook_thread_eternal_id(void* thread_context) {
		if (!thread_context) {
			return DarlingServer::EternalIDInvalid;
		}
		return static_cast<DarlingServer::Thread*>(thread_context)->eternalID();
	};

	static int dtape_hook_thread_set_hw_breakpoints(void* thread_context, const dtape_hw_breakpoint_t breakpoints[DTAPE_HW_BREAKPOINT_COUNT]) {
		return static_cast<DarlingServer::Thread*>(thread_context)->setHardwareBreakpoints(breakpoints);
	};

	static void dtape_hook_current_thread_interrupt_disable(void) {
		DarlingServer::Thread::interruptDisable();
	};

	static void dtape_hook_current_thread_interrupt_enable(void) {
		DarlingServer::Thread::interruptEnable();
	};

	static void dtape_hook_current_thread_syscall_return(int result_code) {
		DarlingServer::Thread::syscallReturn(result_code);
	};

	static void dtape_hook_current_thread_set_bsd_retval(uint32_t retval) {
		DarlingServer::Thread::currentThread()->_bsdReturnValue = retval;
	};

	static bool dtape_hook_current_thread_take_s2c_interrupted(void) {
		auto thread = DarlingServer::Thread::currentThread();
		if (!thread) {
			return false;
		}
		bool interrupted = thread->_s2cInterrupted;
		thread->_s2cInterrupted = false;
		return interrupted;
	};

	static uintptr_t dtape_hook_current_thread_take_stale_mapping(size_t length) {
		auto thread = DarlingServer::Thread::currentThread();
		if (!thread) {
			return 0;
		}
		return thread->_takeReusableStaleMapping(length);
	};

	static bool dtape_hook_task_read_protected_memory(void* task_context, uintptr_t remote_address, void* local_buffer, size_t length) {
		return static_cast<DarlingServer::Process*>(task_context)->readProtectedMemory(remote_address, local_buffer, length);
	};

	static bool dtape_hook_task_read_memory(void* task_context, uintptr_t remote_address, void* local_buffer, size_t length) {
		return static_cast<DarlingServer::Process*>(task_context)->readMemory(remote_address, local_buffer, length);
	};

	static bool dtape_hook_task_write_memory(void* task_context, uintptr_t remote_address, const void* local_buffer, size_t length) {
		return static_cast<DarlingServer::Process*>(task_context)->writeMemory(remote_address, local_buffer, length);
	};

	static dtape_task_t* dtape_hook_task_lookup(int id, bool id_is_nsid, bool retain) {
		auto& registry = DarlingServer::processRegistry();
		auto maybeProcess = (id_is_nsid) ? registry.lookupEntryByNSID(id) : registry.lookupEntryByID(id);
		if (!maybeProcess) {
			return nullptr;
		}
		auto process = *maybeProcess;
		if (retain) {
			dtape_task_retain(process->_dtapeTask);
		}
		return process->_dtapeTask;
	};

	static dtape_task_t* dtape_hook_task_lookup_eternal(dtape_eternal_id_t eid, bool retain) {
		auto& registry = DarlingServer::processRegistry();
		auto maybeProcess = registry.lookupEntryByEternalID(eid);
		if (!maybeProcess) {
			return nullptr;
		}
		auto process = *maybeProcess;
		if (retain) {
			dtape_task_retain(process->_dtapeTask);
		}
		return process->_dtapeTask;
	};

	static size_t dtape_hook_task_list(dtape_task_t** tasks, size_t capacity) {
		auto processes = DarlingServer::processRegistry().copyEntries();
		// the registry is unordered; the creation order is the eternal ID order
		std::sort(processes.begin(), processes.end(), [](const auto& a, const auto& b) {
			return a->eternalID() < b->eternalID();
		});
		size_t count = 0;
		for (const auto& process: processes) {
			if (!process->_dtapeTask) {
				continue;
			}
			if (count < capacity) {
				dtape_task_retain(process->_dtapeTask);
				tasks[count] = process->_dtapeTask;
			}
			++count;
		}
		return count;
	};

	static bool dtape_hook_task_get_cpu_times(void* task_context, dtape_task_cpu_times_t* cpu_times) {
		DarlingServer::Process::CPUTimes times;
		if (!static_cast<DarlingServer::Process*>(task_context)->cpuTimes(times)) {
			return false;
		}
		cpu_times->terminated_user_ns = times.terminatedUserNs;
		cpu_times->terminated_system_ns = times.terminatedSystemNs;
		cpu_times->live_user_ns = times.liveUserNs;
		cpu_times->live_system_ns = times.liveSystemNs;
		return true;
	};

	static bool dtape_hook_task_get_event_counts(void* task_context, dtape_task_event_counts_t* event_counts) {
		DarlingServer::Process::EventCounts counts;
		if (!static_cast<DarlingServer::Process*>(task_context)->eventCounts(counts)) {
			return false;
		}
		event_counts->faults = counts.faults;
		event_counts->pageins = counts.pageins;
		event_counts->context_switches = counts.contextSwitches;
		return true;
	};

	static bool dtape_hook_task_get_memory_info(void* task_context, dtape_memory_info_t* memory_info) {
		DarlingServer::Process::MemoryInfo info;
		try {
			info = static_cast<DarlingServer::Process*>(task_context)->memoryInfo();
		} catch (const std::system_error&) {
			// the process has died (or is dying)
			return false;
		}
		memory_info->virtual_size = info.virtualSize;
		memory_info->resident_size = info.residentSize;
		memory_info->page_size = info.pageSize;
		memory_info->region_count = info.regionCount;
		memory_info->resident_size_peak = info.residentSizePeak;
		memory_info->internal_size = info.internalSize;
		memory_info->external_size = info.externalSize;
		memory_info->swapped_size = info.swappedSize;
		memory_info->phys_footprint = info.physFootprint;
		memory_info->phys_footprint_peak = info.physFootprintPeak;
		return true;
	};

	static bool dtape_hook_task_get_memory_region_info(void* task_context, uintptr_t address, dtape_memory_region_info_t* memory_region_info) {
		int protection;
		try {
			auto info = static_cast<DarlingServer::Process*>(task_context)->memoryRegionInfo(address);
			memory_region_info->start_address = info.startAddress;
			memory_region_info->page_count = info.pageCount;
			memory_region_info->map_offset = info.mapOffset;
			memory_region_info->device = info.device;
			memory_region_info->inode = info.inode;
			protection = info.protection;
			memory_region_info->shared = info.shared;
		} catch (...) {
			return false;
		}
		memory_region_info->protection = dtape_memory_protection_none;
		if (protection & PROT_READ) {
			// for some reason, we can't just do `|=`;
			// the compiler complains about "can't assign `int` to `dtape_memory_protection`" or something like that
			memory_region_info->protection = (dtape_memory_protection_t)(memory_region_info->protection | dtape_memory_protection_read);
		}
		if (protection & PROT_WRITE) {
			memory_region_info->protection = (dtape_memory_protection_t)(memory_region_info->protection | dtape_memory_protection_write);
		}
		if (protection & PROT_EXEC) {
			memory_region_info->protection = (dtape_memory_protection_t)(memory_region_info->protection | dtape_memory_protection_execute);
		}
		return true;
	};

	static uintptr_t dtape_hook_task_allocate_pages(void* task_context, size_t page_count, int protection, uintptr_t address_hint, dtape_memory_flags_t flags) {
		try {
			return static_cast<DarlingServer::Process*>(task_context)->allocatePages(page_count, protection, address_hint, flags & dtape_memory_flag_fixed, flags & dtape_memory_flag_overwrite);
		} catch (std::system_error e) {
			return 0;
		}
	};

	static int dtape_hook_task_free_pages(void* task_context, uintptr_t address, size_t page_count) {
		try {
			static_cast<DarlingServer::Process*>(task_context)->freePages(address, page_count);
			return 0;
		} catch (std::system_error e) {
			return -1;
		}
	};

	// the device and inode that identify the file behind a descriptor, in the same form
	// as the `device` and `inode` of dtape_memory_region_info_t
	static bool dtape_hook_fd_identity(int fd, uint64_t* device, uint64_t* inode) {
		struct stat st;
		if (fstat(fd, &st) < 0) {
			return false;
		}
		*device = ((uint64_t)major(st.st_dev) << 32) | minor(st.st_dev);
		*inode = st.st_ino;
		return true;
	};

	static uintptr_t dtape_hook_task_map_file(void* task_context, int fd, size_t page_count, int protection, uintptr_t address_hint, size_t page_offset, dtape_memory_flags_t flags) {
		try {
			return static_cast<DarlingServer::Process*>(task_context)->mapFile(fd, page_count, protection, address_hint, page_offset, flags & dtape_memory_flag_fixed, flags & dtape_memory_flag_overwrite, flags & dtape_memory_flag_private);
		} catch (std::system_error e) {
			return 0;
		}
	};

	static bool dtape_hook_task_has_locked_memory(void* task_context) {
		return static_cast<DarlingServer::Process*>(task_context)->hasLockedMemory();
	};

	static int dtape_hook_task_open_mapped_file(void* task_context, uint64_t device, uint64_t inode, bool writable, uint64_t* size) {
		try {
			return static_cast<DarlingServer::Process*>(task_context)->openMappedFile(device, inode, writable, *size);
		} catch (...) {
			return -1;
		}
	};

	static uintptr_t dtape_hook_task_get_next_region(void* task_context, uintptr_t address) {
		// a dead process has no regions; getNextRegion()'s ESRCH must not be thrown through the duct-tape's C code
		try {
			return static_cast<DarlingServer::Process*>(task_context)->getNextRegion(address);
		} catch (...) {
			return 0;
		}
	};

	static bool dtape_hook_task_get_region_residency(void* task_context, uintptr_t start_address, uint64_t* private_pages, uint64_t* shared_pages) {
		try {
			return static_cast<DarlingServer::Process*>(task_context)->regionResidency(start_address, *private_pages, *shared_pages);
		} catch (...) {
			return false;
		}
	};

	static int dtape_hook_task_change_protection(void* task_context, uintptr_t address, size_t page_count, int protection, bool keep_executable) {
		try {
			static_cast<DarlingServer::Process*>(task_context)->changeProtection(address, page_count, protection, keep_executable);
			return 0;
		} catch (const std::system_error& e) {
			return e.code().value() ? e.code().value() : EIO;
		}
	};

	static bool dtape_hook_task_sync_memory(void* task_context, uintptr_t address, size_t size, int sync_flags) {
		try {
			static_cast<DarlingServer::Process*>(task_context)->syncMemory(address, size, sync_flags);
			return true;
		} catch (std::system_error e) {
			return false;
		}
	};

	static void dtape_hook_task_context_dispose(void* task_context, dtape_task_t* task) {
		static_cast<DarlingServer::Process*>(task_context)->_dispose(task);
	};

	static dtape_eternal_id_t dtape_hook_task_eternal_id(void* task_context) {
		if (!task_context) {
			return DarlingServer::EternalIDInvalid;
		}
		return static_cast<DarlingServer::Process*>(task_context)->eternalID();
	};

	static void dtape_hook_sq_futex_wake(void* address, int count) {
		// the region is a shared memfd mapping, so the wake is a shared (not private) futex operation
		syscall(SYS_futex, address, FUTEX_WAKE, count, nullptr, nullptr, 0);
	};

	static void dtape_hook_sq_region_release(void* s_map, size_t s_size, void* q_map, size_t q_size) {
		munmap(s_map, s_size);
		munmap(q_map, q_size);
	};

	static bool dtape_hook_task_port_allowed(void* caller_task_context, void* target_task_context, dtape_task_port_flavor_t flavor) {
		using namespace DarlingServer::CodeSigning;

		auto caller = static_cast<DarlingServer::Process*>(caller_task_context);
		auto target = static_cast<DarlingServer::Process*>(target_task_context);

		if (!caller || !target) {
			return true;
		}

		PortFlavor portFlavor = PortFlavor::Control;
		switch (flavor) {
			case dtape_task_port_flavor_name:    portFlavor = PortFlavor::Name; break;
			case dtape_task_port_flavor_inspect: portFlavor = PortFlavor::Inspect; break;
			case dtape_task_port_flavor_read:    portFlavor = PortFlavor::Read; break;
			case dtape_task_port_flavor_control: portFlavor = PortFlavor::Control; break;
		}

		auto state = target->codeSigningState();
		if (state.code_signing_policy == dserver_code_signing_policy_off) {
			return true;
		}

		bool isSelf = (caller == target);
		auto csr = DarlingServer::SystemConfig::sharedInstance().current().csr_active_config;
		auto verdict = applyPolicy(state.code_signing_policy, taskPortRule(isSelf, isSelf ? 0 : caller->guestUID(), isSelf ? 0 : target->guestUID(), state, portFlavor, csr));

		if (verdict == Verdict::Denied) {
			codeSigningLog.warning() << "task_for_pid (flavor " << static_cast<int>(flavor) << ") by " << *caller << " for " << *target << " denied" << codeSigningLog.endLog;
		} else if (verdict == Verdict::WouldDeny) {
			codeSigningLog.info() << "task_for_pid (flavor " << static_cast<int>(flavor) << ") by " << *caller << " for " << *target << " would be denied under enforcement" << codeSigningLog.endLog;
		}

		return verdict != Verdict::Denied;
	};

#if DSERVER_EXTENDED_DEBUG
	static void dtape_hook_task_register_name(void* task_context, uint32_t name, uintptr_t pointer) {
		static_cast<DarlingServer::Process*>(task_context)->_registerName(name, pointer);
	};

	static void dtape_hook_task_unregister_name(void* task_context, uint32_t name) {
		static_cast<DarlingServer::Process*>(task_context)->_unregisterName(name);
	};

	static void dtape_hook_task_add_port_set_member(void* task_context, dtape_port_set_id_t port_set, dtape_port_id_t member) {
		static_cast<DarlingServer::Process*>(task_context)->_addPortSetMember(port_set, member);
	};

	static void dtape_hook_task_remove_port_set_member(void* task_context, dtape_port_set_id_t port_set, dtape_port_id_t member) {
		static_cast<DarlingServer::Process*>(task_context)->_removePortSetMember(port_set, member);
	};

	static void dtape_hook_task_clear_port_set(void* task_context, dtape_port_set_id_t port_set) {
		static_cast<DarlingServer::Process*>(task_context)->_clearPortSet(port_set);
	};
#endif

	static constexpr dtape_hooks_t dtape_hooks = {
		.current_task = dtape_hook_current_task,
		.current_thread = dtape_hook_current_thread,

		.timer_arm = dtape_hook_timer_arm,

		.log = dtape_hook_log,
		.log_enabled = dtape_hook_log_enabled,
		.get_load_info = dtape_hook_get_load_info,

		.thread_suspend = dtape_hook_thread_suspend,
		.thread_resume = dtape_hook_thread_resume,
		.thread_terminate = dtape_hook_thread_terminate,
		.thread_create_kernel = dtape_hook_thread_create_kernel,
		.thread_setup = dtape_hook_thread_setup,
		.thread_set_pending_signal = dtape_hook_thread_set_pending_signal,
		.thread_set_pending_call_override = dtape_hook_thread_set_pending_call_override,
		.thread_lookup = dtape_hook_thread_lookup,
		.thread_lookup_eternal = dtape_hook_thread_lookup_eternal,
		.thread_get_state = dtape_hook_thread_get_state,
		.thread_get_stats = dtape_hook_thread_get_stats,
		.thread_get_cpu_time = dtape_hook_thread_get_cpu_time,
		.thread_send_signal = dtape_hook_thread_send_signal,
		.thread_context_dispose = dtape_hook_thread_context_dispose,
		.thread_eternal_id = dtape_hook_thread_eternal_id,
		.thread_set_hw_breakpoints = dtape_hook_thread_set_hw_breakpoints,

		.current_thread_interrupt_disable = dtape_hook_current_thread_interrupt_disable,
		.current_thread_interrupt_enable = dtape_hook_current_thread_interrupt_enable,
		.current_thread_syscall_return = dtape_hook_current_thread_syscall_return,
		.current_thread_set_bsd_retval = dtape_hook_current_thread_set_bsd_retval,
		.current_thread_take_s2c_interrupted = dtape_hook_current_thread_take_s2c_interrupted,
		.current_thread_take_stale_mapping = dtape_hook_current_thread_take_stale_mapping,

		.task_read_memory = dtape_hook_task_read_memory,
		.task_write_memory = dtape_hook_task_write_memory,
		.task_read_protected_memory = dtape_hook_task_read_protected_memory,
		.task_lookup = dtape_hook_task_lookup,
		.task_lookup_eternal = dtape_hook_task_lookup_eternal,
		.task_list = dtape_hook_task_list,
		.task_get_memory_info = dtape_hook_task_get_memory_info,
		.task_get_cpu_times = dtape_hook_task_get_cpu_times,
		.task_get_event_counts = dtape_hook_task_get_event_counts,
		.task_get_memory_region_info = dtape_hook_task_get_memory_region_info,
		.task_allocate_pages = dtape_hook_task_allocate_pages,
		.task_free_pages = dtape_hook_task_free_pages,
		.task_map_file = dtape_hook_task_map_file,
		.fd_identity = dtape_hook_fd_identity,
		.task_open_mapped_file = dtape_hook_task_open_mapped_file,
		.task_has_locked_memory = dtape_hook_task_has_locked_memory,
		.task_get_next_region = dtape_hook_task_get_next_region,
		.task_get_region_residency = dtape_hook_task_get_region_residency,
		.task_change_protection = dtape_hook_task_change_protection,
		.task_sync_memory = dtape_hook_task_sync_memory,
		.task_context_dispose = dtape_hook_task_context_dispose,
		.task_eternal_id = dtape_hook_task_eternal_id,
		.task_port_allowed = dtape_hook_task_port_allowed,

		.sq_futex_wake = dtape_hook_sq_futex_wake,
		.sq_region_release = dtape_hook_sq_region_release,

#if DSERVER_EXTENDED_DEBUG
		.task_register_name = dtape_hook_task_register_name,
		.task_unregister_name = dtape_hook_task_unregister_name,
		.task_add_port_set_member = dtape_hook_task_add_port_set_member,
		.task_remove_port_set_member = dtape_hook_task_remove_port_set_member,
		.task_clear_port_set = dtape_hook_task_clear_port_set,
#endif
	};
};

// set while the main loop runs a call inline; the loop flushes the outbox itself right afterwards, so no eventfd wakeup is needed
static thread_local bool runningInline = false;

// bind() uses sun_path as a NUL-terminated string and strncpy() would silently cut a longer path, leaving the socket under the cut name
void DarlingServer::checkSocketPathLength(const std::string& path) {
	struct sockaddr_un addr;
	if (path.size() >= sizeof(addr.sun_path)) {
		throw std::runtime_error("darlingserver socket path is " + std::to_string(path.size()) + " bytes, over the " + std::to_string(sizeof(addr.sun_path) - 1) + "-byte limit of sun_path: " + path + "; use a shorter prefix path");
	}
}

DarlingServer::Server::Server(std::string prefix):
	_prefix(prefix),
	_socketPath(_prefix + "/.darlingserver.sock"),
	_alivePath(_prefix + "/.darlingserver.alive"),
	_workQueue(std::bind(&Server::_worker, this, std::placeholders::_1))
{
	sharedInstancePointer = this;

	// remove the old socket (if it exists)
	unlink(_socketPath.c_str());

	// A client blocked in recvmsg() on its datagram socket is not told that the server died; see _aliveFD.
	// Opening a FIFO for reading and writing does not block, and keeps a writer until this process is gone.
	unlink(_alivePath.c_str());
	if (mkfifo(_alivePath.c_str(), 0600) != 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create the server's life FIFO");
	}
	_aliveFD = open(_alivePath.c_str(), O_RDWR | O_CLOEXEC);
	if (_aliveFD < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to open the server's life FIFO");
	}
	// Nobody else is to open it for writing: another writer would keep it open after the server's death, and
	// writing to it would signal every process.
	if (fchmod(_aliveFD, 0400) != 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to set the permissions of the server's life FIFO");
	}

	// create the socket
	_listenerSocket = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (_listenerSocket < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create socket");
	}

	int passCred = 1;
	if (setsockopt(_listenerSocket, SOL_SOCKET, SO_PASSCRED, &passCred, sizeof(passCred)) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to set SO_PASSCRED on socket");
	}

	struct sockaddr_un addr;
	addr.sun_family = AF_UNIX;
	addr.sun_path[sizeof(addr.sun_path) - 1] = '\0';
	strncpy(addr.sun_path, _socketPath.c_str(), sizeof(addr.sun_path) - 1);

	if (bind(_listenerSocket, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to bind socket");
	}

	// the mode bind() gives the socket depends on the inherited umask (or a default ACL on the prefix)
	if (chmod(_socketPath.c_str(), 0600) != 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to set socket permissions");
	}

	_wakeupFD = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	if (_wakeupFD < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create eventfd for on-demand epoll wakeups");
	}
	// until this is set the handler's write fails harmlessly with EBADF
	_stateDumpWakeFD = _wakeupFD;

	_epollFD = epoll_create1(EPOLL_CLOEXEC);
	if (_epollFD < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create epoll context");
	}

	struct epoll_event settings;
	settings.data.ptr = this;
	settings.events = EPOLLIN | EPOLLOUT | EPOLLET;

	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, _listenerSocket, &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to add listener socket to epoll context");
	}

	settings.data.ptr = &_wakeupFD;
	settings.events = EPOLLIN | EPOLLONESHOT;

	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, _wakeupFD, &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to add eventfd to epoll context");
	}

	_outbox.setMessageArrivalNotificationCallback([this]() {
		// we don't really have to worry about the eventfd overflowing;
		// if it does, that means the main loop has been waiting a LONG time for the listener socket to become writable again.
		// in that case, we don't really care if the eventfd is being incremented; we can't send anything anyways.
		// once the socket becomes writable again, the eventfd will be monitored again.
		if (runningInline) {
			return;
		}
		eventfd_write(_wakeupFD, 1);
	});

	_timerFD = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	if (_timerFD < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to create timer descriptor");
	}

	settings.data.ptr = &_timerFD;
	settings.events = EPOLLIN;

	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, _timerFD, &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to add timer descriptor to epoll context");
	}
};

DarlingServer::Server::~Server() {
	// the SIGUSR1 handler writes to this descriptor from any thread; once it is closed the number can belong to anything else
	_stateDumpWakeFD = -1;
	close(_epollFD);
	close(_wakeupFD);
	close(_listenerSocket);
	unlink(_socketPath.c_str());
	unlink(_alivePath.c_str());
	close(_aliveFD);
};

uint64_t DarlingServer::Server::monotonicNs() {
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
};

// inbound messages whose Call::callFromMessage threw; touched only by the main loop
static uint64_t unroutableDropped = 0;

uint64_t DarlingServer::Server::unroutableDropCount() {
	return unroutableDropped;
};

#ifndef DSERVER_SPIN_US_DEFAULT
	#define DSERVER_SPIN_US_DEFAULT 20
#endif

// the gap that enters the moving average is capped at this many spin windows, so one long pause does not keep the
// server from looking for long once calls come close together again
static constexpr uint64_t spinGapCapWindows = 4;
// how many looks in a row may find no call before the server stops looking
static constexpr unsigned int spinMissLimit = 8;
// how many calls in a row must come within the spin window before a server that stopped looking starts again
static constexpr unsigned int spinCloseCallsToResume = 4;

// a hint to the CPU that this is a spin-wait loop (gives a sibling hardware thread most of the core)
static inline void spinHint() {
#if defined(__x86_64__) || defined(__i386__)
	__builtin_ia32_pause();
#elif defined(__aarch64__)
	__asm__ __volatile__("yield");
#endif
};

void DarlingServer::Server::_noteCallForSpin(uint64_t arrivalNs) {
	const uint64_t gap = arrivalNs - _lastCallNs;
	const uint64_t cap = _spinNs * spinGapCapWindows;
	const uint64_t cappedGap = (gap < cap) ? gap : cap;

	// moving average with a weight of 1/4 for the newest gap
	_gapAverageNs = _gapAverageNs - _gapAverageNs / 4 + cappedGap / 4;

	if (_spinArmed) {
		// this call came while the server was looking for it
		_spinMisses = 0;
	}

	if (gap < _spinNs) {
		if (_closeCalls < spinCloseCallsToResume) {
			++_closeCalls;
		}
	} else {
		_closeCalls = 0;
	}

	if (_spinBackedOff && _closeCalls >= spinCloseCallsToResume) {
		_spinBackedOff = false;
		_spinMisses = 0;
	}

	_lastCallNs = monotonicNs();
	_spinArmed = !_spinBackedOff && _gapAverageNs < _spinNs;
};

// a monitor's callback that throws (a kqchan socket's short message, an unknown number, a thread that has gone) would
// leave the main loop and end the server: the monitor is dropped instead
void DarlingServer::Server::_dropMonitorThatThrew(std::shared_ptr<Monitor> monitor, const char* what) {
	serverLog.error() << "a monitor's callback threw (" << what << "); the monitor is dropped" << serverLog.endLog;
	try {
		removeMonitor(monitor);
	} catch (const std::exception& e) {
		// the callback may have closed its descriptor already
		serverLog.error() << "the monitor could not be removed (" << e.what() << ")" << serverLog.endLog;
	}
};

void DarlingServer::Server::requestStateDump() {
	_stateDumpRequested = true;
	// the loop may be asleep in epoll_wait; the result is ignored, a full eventfd already means a wake-up is pending
	(void)!eventfd_write(_stateDumpWakeFD, 1);
};

void DarlingServer::Server::_dumpState() {
	try {
		// one string, one log call: log messages are written without a lock and would interleave with other threads' lines
		std::ostringstream out;
		const auto threads = threadRegistry().copyEntries();
		out << "state dump: server pid=" << getpid() << " prefix=" << _prefix
			<< " uptimeMs=" << (monotonicNs() - _startNs) / 1000000
			<< " processes=" << processRegistry().size() << " threads=" << threads.size()
			<< " outgoingDrops=" << MessageQueue::outgoingDropCount()
			<< " receiveBufferDrops=" << MessageQueue::incomingDropCount()
			<< " unroutableDrops=" << unroutableDropped << "\n";
		for (const auto& thread: threads) {
			thread->describeState(out);
			out << "\n";
		}
		serverLog.error() << out.str() << serverLog.endLog;
	} catch (const std::exception& e) {
		serverLog.error() << "state dump failed: " << e.what() << serverLog.endLog;
	}
};

void DarlingServer::Server::start() {
	{
		const char* spin = getenv("DSERVER_SPIN_US");
		unsigned long us = DSERVER_SPIN_US_DEFAULT;
		if (spin && *spin) {
			char* end = nullptr;
			unsigned long v = strtoul(spin, &end, 10);
			if (end && *end == '\0' && v <= 1000) {
				us = v;
			}
		}
		_spinNs = us * 1000;
		// no calls yet: start as after a long pause
		_gapAverageNs = _spinNs * spinGapCapWindows;
	}

	Thread::interruptDisable();
	dtape_init(&DTapeHooks::dtape_hooks);
	Thread::interruptEnable();

	// force the kernel process to be created now
	Process::kernelProcess();

	// perform dtape initialization that requires a microthread context
	Thread::kernelSync(dtape_init_in_thread);

	_startNs = monotonicNs();

	while (true) {
		// first, before any path that `continue`s: the EINTR and retry-timer paths below skip everything after `epoll_wait`
		if (_stateDumpRequested.exchange(false)) {
			_dumpState();
		}

		if (_canRead) {
			const uint64_t arrivalNs = _spinNs ? monotonicNs() : 0;
			_canRead = _inbox.receiveMany(_listenerSocket);

			bool gotCall = false;
			while (auto msg = _inbox.pop()) {
				gotCall = true;
				// TODO: this could be done concurrently
				auto senderPid = msg->pid();
				std::shared_ptr<DarlingServer::Call> call;
				try {
					call = DarlingServer::Call::callFromMessage(std::move(*msg));
				} catch (const std::exception& e) {
					serverLog.error() << "Dropping message from PID " << senderPid << " (its client gets no reply): " << e.what() << " (" << ++unroutableDropped << " so far)" << serverLog.endLog;
					continue;
				}
				if (call) {
					dispatchCall(call->thread());
				}
			}
			if (gotCall && _spinNs) {
				_noteCallForSpin(arrivalNs);
			}
		}

		// reset the eventfd by reading from it (only needed once it has fired; it is one-shot, so a fired eventfd is no longer armed)
		if (!_wakeupArmed) {
			eventfd_t value;
			eventfd_read(_wakeupFD, &value);
		}

		if (_canWrite) {
			_canWrite = _outbox.sendMany(_listenerSocket);
		}

		// the eventfd is only watched while we can write; avoid the syscall when that hasn't changed
		if (_wakeupArmed != _canWrite) {
			struct epoll_event settings;
			settings.data.ptr = &_wakeupFD;
			settings.events = (_canWrite) ? (EPOLLIN | EPOLLONESHOT) : 0;

			if (epoll_ctl(_epollFD, EPOLL_CTL_MOD, _wakeupFD, &settings) < 0) {
				throw std::system_error(errno, std::generic_category(), "Failed to modify eventfd in epoll context");
			}

			_wakeupArmed = _canWrite;
		}

		struct epoll_event events[16];

		// right after a call that came close to the previous ones, look for the next one without sleeping (see _spinNs)
		bool spinning = false;
		if (_spinArmed) {
			if (monotonicNs() - _lastCallNs < _spinNs) {
				spinning = true;
			} else {
				// the window passed without a call
				_spinArmed = false;
				if (++_spinMisses >= spinMissLimit) {
					_spinBackedOff = true;
				}
			}
		}

		// While the main loop believes the socket is full it waits for an EPOLLOUT edge, which is not promised after
		// ENOBUFS or ENOMEM, and can be missed when another thread sends the queued replies and the loop is left with
		// _canWrite false and the eventfd disarmed. A short timer bounds both; it only runs while _canWrite is false.
		static constexpr int unwritableRetryMs = 10;
		int sendRetryMs = _outbox.retryTimeoutMs();
		if (sendRetryMs < 0 && !_canWrite) {
			sendRetryMs = unwritableRetryMs;
		}

		// the timeout is -1 only while `_canWrite` is true, and the eventfd is armed whenever `_canWrite` is (the arming
		// block above), so a state-dump wake-up can always interrupt this wait; do not arm it while unwritable, that would
		// spin the loop on outbox notifications
		int ret = epoll_wait(_epollFD, events, 16, spinning ? 0 : sendRetryMs);

		if (!spinning && sendRetryMs >= 0) {
			// retry on every wake-up, not only on a timeout: other events can come more often than the retry time
			_canWrite = true;
			if (ret == 0) {
				continue;
			}
		}

		if (ret == 0 && spinning) {
			// about 0.4 us between looks on x86: fewer syscalls, and the core's other hardware thread (often the
			// client that will call next) keeps most of its time
			for (int i = 0; i < 32; i++) {
				spinHint();
			}
			continue;
		}

		if (ret < 0) {
			if (errno == EINTR) {
				continue;
			}

			throw std::system_error(errno, std::generic_category(), "Failed to wait on epoll context");
		}

		for (size_t i = 0; i < ret; ++i) {
			struct epoll_event* event = &events[i];

			if (event->data.ptr == this) {
				if (event->events & EPOLLIN) {
					_canRead = true;
				}

				if (event->events & EPOLLOUT) {
					_canWrite = true;
				}
			} else if (event->data.ptr == &_wakeupFD) {
				// one-shot: the kernel disarmed it when it reported the event
				_wakeupArmed = false;
				// we allow the loop to go back to the top and try to send some messages
				// (if _canWrite is true, the eventfd will be reset; otherwise, there's no point in resetting it)
			} else if (event->data.ptr == &_timerFD) {
				std::unique_lock lock(_timerLock);
				uint64_t expirations = 0;

				if (read(_timerFD, &expirations, sizeof(expirations)) < 0) {
					if (errno == EAGAIN) {
						// spurious event?
						continue;
					}

					throw std::system_error(errno, std::generic_category(), "Failed to read from timerfd");
				}

				if (expirations < 1) {
					// spurious expiration?
					continue;
				}

				// we're done handling the timerfd;
				// we don't need to lock anymore (and the following call might need to arm the timer again)
				lock.unlock();

				// dtape_timer_fired() calls duct-taped functions that may need to wait (briefly), so it needs to be called in a microthread
				Thread::kernelAsync(dtape_timer_fired);
			} else {
				Monitor* monitor = static_cast<Monitor*>(event->data.ptr);
				std::shared_ptr<Monitor> aliveMonitor = nullptr;

				// check whether the monitor is still valid
				_monitorsLock.lock();
				for (const auto& mon: _monitors) {
					if (mon.get() == monitor) {
						aliveMonitor = mon;
						break;
					}
				}
				_monitorsLock.unlock();

				// if the monitor died/was removed, ignore the event
				if (!aliveMonitor) {
					continue;
				}

				try {
					aliveMonitor->_callback(aliveMonitor, static_cast<Monitor::Event>(event->events & (EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP)));
				} catch (const std::exception& e) {
					_dropMonitorThatThrew(aliveMonitor, e.what());
				} catch (...) {
					_dropMonitorThatThrew(aliveMonitor, "not a std::exception");
				}
			}
		}

		// as our final job on this wakeup, clear the list of monitors waiting to be removed.
		// this will destroy those references, possibly causing the monitors to be deallocated.
		//
		// it's necessary to do this instead of just removing them in removeMonitor in order to
		// avoid a potential race between an existing monitor being removed in removeMonitor,
		// another being subsequently created for the same address and added to the server,
		// and an event being received for the original monitor.
		//
		// since we keep a reference to the shared_ptrs until the end of this event loop iteration,
		// there's no chance that a new monitor will be created with the same address as a monitor
		// for which an event was returned in this event loop iteration.
		_monitorsLock.lock();
		_monitorsWaitingToDie.clear();
		_monitorsLock.unlock();
	}

	// shouldn't ever be reached (exiting the main loop would be an error), but just in case
	dtape_deinit();
};

void DarlingServer::Server::monitorInitProcess(pid_t pid, int launcherPipe) {
	int pidfd = syscall(SYS_pidfd_open, pid, 0);
	if (pidfd < 0) {
		serverLog.error() << "cannot watch launchd's process: " << strerror(errno) << serverLog.endLog;
		return;
	}

	addMonitor(std::make_shared<Monitor>(std::make_shared<FD>(pidfd), Monitor::Event::Readable, false, false, [pid, launcherPipe](std::shared_ptr<Monitor>, Monitor::Event) {
		int status;
		const pid_t waited = waitpid(pid, &status, WNOHANG);
		if (waited == 0) {
			return;
		}

		if (waited != pid) {
			// reaped by the ptrace attach to launchd's main thread (Thread::Thread()), which waits for the same pid
			serverLog.error() << "launchd exited; stopping" << serverLog.endLog;
			_exit(1);
		}

		if (WIFSIGNALED(status)) {
			serverLog.error() << "launchd was killed by signal " << WTERMSIG(status) << " (" << strsignal(WTERMSIG(status)) << "); stopping" << serverLog.endLog;
		} else if (WEXITSTATUS(status) != 0) {
			serverLog.error() << "launchd exited with status " << WEXITSTATUS(status) << "; stopping" << serverLog.endLog;
		}

		// the launcher may be gone (EPIPE; SIGPIPE is ignored)
		if (write(launcherPipe, &status, sizeof(status)) < 0) {
			serverLog.debug() << "no launcher is waiting for launchd's status" << serverLog.endLog;
		}
		_exit(1);
	}));
};

void DarlingServer::Server::monitorProcess(std::shared_ptr<Process> process) {
	// the this-capture here is safe because the Server will always out-live everything else
	std::weak_ptr<Process> weakProcess = process;
	auto monitor = std::make_shared<Monitor>(process->_pidfd, Monitor::Event::Readable | Monitor::Event::HangUp, false, false, [this, weakProcess](std::shared_ptr<Monitor> thisMonitor, Monitor::Event events) {
		removeMonitor(thisMonitor);

		auto process = weakProcess.lock();

		if (!process) {
			// the process already died...
			return;
		}

		process->notifyDead();
	});

	addMonitor(monitor);
};

DarlingServer::Server& DarlingServer::Server::sharedInstance() {
	return *sharedInstancePointer;
};

std::string DarlingServer::Server::prefix() const {
	return _prefix;
};

// a thread whose work throws (doWork() finding both a pending call and a pending continuation, for one) would end the
// server, and with it every process: the thread's process is ended instead
static void workThrew(const std::shared_ptr<DarlingServer::Thread>& thread, const char* what) {
	auto process = thread->process();
	serverLog.error() << *thread << ": its work threw (" << what << "); its process is ended" << serverLog.endLog;
	if (process && process != DarlingServer::Process::kernelProcess()) {
		kill(process->id(), SIGKILL);
	}
};

void DarlingServer::Server::_worker(std::shared_ptr<Thread> thread) {
	try {
		thread->doWork();
	} catch (const std::exception& e) {
		workThrew(thread, e.what());
	} catch (...) {
		workThrew(thread, "not a std::exception");
	}
};

void DarlingServer::Server::dispatchCall(std::shared_ptr<Thread> thread) {
	runningInline = true;
	bool ranInline = _workQueue.tryRunInline(thread);
	runningInline = false;
	if (!ranInline) {
		_workQueue.push(std::move(thread));
	}
}

void DarlingServer::Server::dispatchRingCall(std::shared_ptr<Thread> thread) {
	const uint64_t arrival = _spinNs ? monotonicNs() : 0;
	dispatchCall(std::move(thread));
	if (_spinNs) {
		_noteCallForSpin(arrival);
	}
}

void DarlingServer::Server::scheduleThread(std::shared_ptr<Thread> thread) {
	_workQueue.push(thread);
};

static void reserveMonitorSlot(std::vector<std::shared_ptr<DarlingServer::Monitor>>& monitors) {
	if (monitors.size() < monitors.capacity()) {
		return;
	}
	const auto capacity = monitors.capacity();
	const auto maximum = monitors.max_size();
	if (capacity == maximum) {
		throw std::length_error("Monitor registry capacity exhausted");
	}
	// Grow geometrically without overflowing size_t or exceeding max_size.
	const auto next = capacity == 0 ? 1 : capacity <= maximum / 2 ? capacity * 2 : maximum;
	monitors.reserve(next);
};

void DarlingServer::Server::addMonitor(std::shared_ptr<Monitor> monitor) {
	std::unique_lock registryLock(_monitorsLock);
	if (std::find(_monitors.begin(), _monitors.end(), monitor) != _monitors.end()) {
		return;
	}

	// Keep the established registry -> monitor lock order. Reserve before
	// epoll changes state; a failed allocation must leave no registration.
	std::unique_lock monitorLock(monitor->_lock);
	reserveMonitorSlot(_monitors);

	struct epoll_event settings{};
	settings.data.ptr = monitor.get();
	settings.events = monitor->_events;

	if (epoll_ctl(_epollFD, EPOLL_CTL_ADD, monitor->_fd->fd(), &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to add descriptor to epoll context");
	}

	// Capacity is available and shared_ptr copying does not throw, so ownership
	// can now be published without another allocation.
	_monitors.push_back(monitor);
	monitor->_server = this;
};

void DarlingServer::Server::removeMonitor(std::shared_ptr<Monitor> monitor) {
	{
		std::unique_lock registryLock(_monitorsLock);
		auto position = std::find(_monitors.begin(), _monitors.end(), monitor);
		if (position == _monitors.end()) {
			return;
		}

		std::unique_lock monitorLock(monitor->_lock);
		// Deferred ownership is necessary for raw event pointers already
		// returned by epoll_wait. Make its only allocation before epoll DEL.
		reserveMonitorSlot(_monitorsWaitingToDie);
		if (epoll_ctl(_epollFD, EPOLL_CTL_DEL, monitor->_fd->fd(), NULL) < 0) {
			throw std::system_error(errno, std::generic_category(), "Failed to remove descriptor from epoll context");
		}

		// No allocation follows the native change: shared_ptr copy/move and
		// destruction are nonthrowing. Preserve the existing batch boundary.
		_monitorsWaitingToDie.push_back(monitor);
		_monitors.erase(position);
		monitor->_server = nullptr;
	}

	// force an event loop wakeup (so the removal can be finalized as soon as possible)
	eventfd_write(_wakeupFD, 1);
};

DarlingServer::Monitor::Monitor(std::shared_ptr<FD> descriptor, Event events, bool edgeTriggered, bool oneshot, std::function<void(std::shared_ptr<Monitor>, Event)> callback):
	_fd(descriptor),
	_userEvents(events),
	_events((uint32_t)events | (oneshot ? EPOLLONESHOT : 0) | (edgeTriggered ? EPOLLET : 0)),
	_callback(callback),
	_server(nullptr)
	{};

void DarlingServer::Monitor::enable(bool edgeTriggered, bool oneshot) {
	std::unique_lock lock(_lock);

	if (!_server) {
		return;
	}

	_events = (uint32_t)_userEvents;

	if (edgeTriggered) {
		_events |= EPOLLET;
	} else {
		_events &= ~EPOLLET;
	}

	if (oneshot) {
		_events |= EPOLLONESHOT;
	} else {
		_events &= ~EPOLLONESHOT;
	}

	struct epoll_event settings;
	settings.data.ptr = this;
	settings.events = _events;

	if (epoll_ctl(_server->_epollFD, EPOLL_CTL_MOD, _fd->fd(), &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to modify descriptor in epoll context");
	}
};

void DarlingServer::Monitor::disable() {
	std::unique_lock lock(_lock);

	if (!_server) {
		return;
	}

	_events = 0;

	struct epoll_event settings;
	settings.data.ptr = this;
	settings.events = _events;

	if (epoll_ctl(_server->_epollFD, EPOLL_CTL_MOD, _fd->fd(), &settings) < 0) {
		throw std::system_error(errno, std::generic_category(), "Failed to modify descriptor in epoll context");
	}
};

void DarlingServer::Monitor::setEvents(Event events) {
	std::unique_lock lock(_lock);
	uint32_t mask = static_cast<uint32_t>(events) | (_events & (EPOLLET | EPOLLONESHOT));
	if (mask == _events)
		return;
	if (_server) {
		struct epoll_event settings{};
		settings.data.ptr = this;
		settings.events = mask;
		if (epoll_ctl(_server->_epollFD, EPOLL_CTL_MOD, _fd->fd(), &settings) < 0)
			throw std::system_error(errno, std::generic_category(), "Failed to modify descriptor in epoll context");
	}
	_events = mask;
	_userEvents = events;
};

std::shared_ptr<DarlingServer::FD> DarlingServer::Monitor::fd() const {
	return _fd;
};

void DarlingServer::Server::sendMessage(Message&& message) {
	// send it from this thread instead of waking the main loop for it; the main loop is only woken (through the
	// outbox's notification callback) when the socket is full, and then sends the rest once it is writable again
	try {
		_outbox.pushAndSend(std::move(message), _listenerSocket);
	} catch (const std::system_error&) {
		// the messages stay in the outbox and the main loop has been notified: its sendMany() reports the error,
		// as it did before replies were sent from here
	}
};
