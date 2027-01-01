#include <darlingserver/duct-tape/stubs.h>

#include <kern/host.h>
#include <mach_debug/mach_debug.h>

#include <libsimple/lock.h>

#include <darlingserver/duct-tape/processor.h>
#include <darlingserver/duct-tape/task.h>

// Linux sysinfo (from the sysinfo man page)
struct sysinfo {
	long uptime;
	unsigned long loads[3];
	unsigned long totalram;
	unsigned long freeram;
	unsigned long sharedram;
	unsigned long bufferram;
	unsigned long totalswap;
	unsigned long freeswap;
	unsigned short procs;
	unsigned long totalhigh;
	unsigned long freehigh;
	unsigned int mem_unit;
	char _f[20 - 2 * sizeof(long) - sizeof(int)];
};
int sysinfo(struct sysinfo *info);

// Linux sysconf
long sysconf(int name);
#define _SC_NPROCESSORS_CONF 83
#define _SC_NPROCESSORS_ONLN 84
#define _SC_PAGESIZE 30

// Linux file access
int open(const char* path, int flags, ...);
long read(int fd, void* buffer, unsigned long count);
int close(int fd);
#define LINUX_O_RDONLY 0
#define LINUX_O_CLOEXEC 02000000

// reads the first CPU number from cpu<N>/topology/thread_siblings_list.
// returns false if the CPU has no topology information (e.g. it's offline).
static bool first_thread_sibling(unsigned long cpu, unsigned long* first) {
	static const char prefix[] = "/sys/devices/system/cpu/cpu";
	static const char suffix[] = "/topology/thread_siblings_list";
	char path[sizeof(prefix) + 20 + sizeof(suffix)];
	char digits[20];
	size_t digit_count = 0;
	size_t length = 0;
	char buffer[32];
	long result;
	int fd;

	do {
		digits[digit_count++] = '0' + (cpu % 10);
		cpu /= 10;
	} while (cpu != 0);

	memcpy(path, prefix, sizeof(prefix) - 1);
	length = sizeof(prefix) - 1;
	while (digit_count > 0) {
		path[length++] = digits[--digit_count];
	}
	memcpy(&path[length], suffix, sizeof(suffix));

	fd = open(path, LINUX_O_RDONLY | LINUX_O_CLOEXEC);
	if (fd < 0) {
		return false;
	}
	result = read(fd, buffer, sizeof(buffer) - 1);
	close(fd);

	if (result <= 0 || buffer[0] < '0' || buffer[0] > '9') {
		return false;
	}
	buffer[result] = '\0';

	*first = 0;
	for (const char* ptr = buffer; *ptr >= '0' && *ptr <= '9'; ++ptr) {
		*first = (*first * 10) + (*ptr - '0');
	}
	return true;
};

// counts the physical cores that have at least one online CPU.
// returns 0 if the topology can't be determined.
static uint32_t count_online_cores(uint32_t max_cpus) {
	uint32_t cores = 0;

	for (uint32_t cpu = 0; cpu < max_cpus; ++cpu) {
		unsigned long first;

		if (!first_thread_sibling(cpu, &first)) {
			continue;
		}

		// the sibling list only contains online CPUs, so each core with an online
		// CPU has exactly one CPU that is the first entry in its own sibling list
		if (first == cpu) {
			++cores;
		}
	}

	return cores;
};

static void cache_core_count(void* context) {
	uint32_t* cached_core_count = context;
	*cached_core_count = count_online_cores(sysconf(_SC_NPROCESSORS_CONF));
};

static void cache_sysinfo(void* context) {
	struct sysinfo* cached_sysinfo = context;

	if (sysinfo(cached_sysinfo) < 0) {
		panic("Failed to retrieve sysinfo");
	}
};

// the configured memory size (`MemorySize` in the platform identity), or 0 for the host's
static uint64_t configured_memory_size = 0;

void dtape_host_set_memory_size(uint64_t memory_size) {
	__atomic_store_n(&configured_memory_size, memory_size, __ATOMIC_RELAXED);
};

#if __x86_64__ || __i386__
static void host_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t regs[4]) {
	__asm__ volatile("cpuid" : "=a"(regs[0]), "=b"(regs[1]), "=c"(regs[2]), "=d"(regs[3]) : "a"(leaf), "c"(subleaf));
};

// XNU picks the subtype once at boot: the "Haswell feature subset" one (x86_64h) when the CPU has
// every feature that such code may use (FMA, SSE4.2, MOVBE, POPCNT, AVX, LZCNT, BMI1, AVX2, BMI2),
// otherwise CPU_SUBTYPE_X86_ARCH1
static void cache_x86_cpu_subtype(void* context) {
	cpu_subtype_t* subtype = context;
	uint32_t regs[4];
	uint32_t max_leaf;
	uint32_t max_extended_leaf;
	bool has_subset;

	*subtype = CPU_SUBTYPE_X86_ARCH1;

	host_cpuid(0, 0, regs);
	max_leaf = regs[0];
	host_cpuid(0x80000000, 0, regs);
	max_extended_leaf = regs[0];
	if (max_leaf < 7 || max_extended_leaf < 0x80000001) {
		return;
	}

	host_cpuid(1, 0, regs);
	has_subset = (regs[2] & (1u << 12)) // FMA
		&& (regs[2] & (1u << 20)) // SSE4.2
		&& (regs[2] & (1u << 22)) // MOVBE
		&& (regs[2] & (1u << 23)) // POPCNT
		&& (regs[2] & (1u << 28)); // AVX

	host_cpuid(0x80000001, 0, regs);
	has_subset = has_subset && (regs[2] & (1u << 5)); // LZCNT

	host_cpuid(7, 0, regs);
	has_subset = has_subset
		&& (regs[1] & (1u << 3)) // BMI1
		&& (regs[1] & (1u << 5)) // AVX2
		&& (regs[1] & (1u << 8)); // BMI2

	if (has_subset) {
		*subtype = CPU_SUBTYPE_X86_64_H;
	}
};
#endif

// QUIRK: the CPU type and subtype of the host are those of the architecture the asking program runs as, not of the
// machine: a translated program sees a machine of its own architecture. Not documented. Evidence: black-box
// observation on macOS 27.3 on Apple silicon (tier 2), where host_info() and the hw.cputype and hw.cpusubtype sysctls
// answer ARM64/ARM64E to an arm64 program and X86/486 to an x86_64 one.
// Test: tests/src/host_info_cpu_subtype.c in Darling
static bool caller_is_translated_arm64(void) {
#if __x86_64__ || __i386__
	task_t task = current_task();
	return task != TASK_NULL && dtape_task_for_xnu_task(task)->architecture == dserver_rpc_architecture_arm64;
#else
	return false;
#endif
};

static bool caller_is_ppc(void) {
	task_t task = current_task();
	return task != TASK_NULL && dtape_task_for_xnu_task(task)->architecture == dserver_rpc_architecture_ppc;
};

// The PowerPC processor the caller runs on: a G4 (7400) if its commpage, which the loader fills, says that there is
// AltiVec, otherwise a G3 (750)
static cpu_subtype_t caller_ppc_subtype(void) {
	const user_addr_t cpu_capabilities = 0xffff8020; // _COMM_PAGE_CPU_CAPABILITIES of <ppc/cpu_capabilities.h>
	const uint32_t has_altivec = 0x01; // kHasAltivec
	uint32_t capabilities;

	if (copyin(cpu_capabilities, &capabilities, sizeof(capabilities))) {
		return CPU_SUBTYPE_POWERPC_750;
	}
	return (__builtin_bswap32(capabilities) & has_altivec) ? CPU_SUBTYPE_POWERPC_7400 : CPU_SUBTYPE_POWERPC_750;
};

cpu_type_t dtape_host_cpu_type(void) {
	if (caller_is_ppc()) {
		return CPU_TYPE_POWERPC;
	}
	if (caller_is_translated_arm64()) {
		return CPU_TYPE_ARM64;
	}
#if __x86_64__ || __i386__
	// without the 64-bit ABI bit, for 32-bit and 64-bit callers alike, as XNU
	return CPU_TYPE_X86;
#elif __aarch64__
	return CPU_TYPE_ARM64;
#else
	#error Unknown CPU type
#endif
};

cpu_subtype_t dtape_host_cpu_subtype(void) {
	if (caller_is_ppc()) {
		return caller_ppc_subtype();
	}
	if (caller_is_translated_arm64()) {
		return CPU_SUBTYPE_ARM64E;
	}
#if __x86_64__ || __i386__
	static libsimple_once_t once_token = LIBSIMPLE_ONCE_INITIALIZER;
	static cpu_subtype_t cached_subtype;

	libsimple_once(&once_token, cache_x86_cpu_subtype, &cached_subtype);
	return cached_subtype;
#elif __aarch64__
	return CPU_SUBTYPE_ARM64_ALL;
#else
	#error Unknown CPU type
#endif
};

kern_return_t host_info(host_t host, host_flavor_t flavor, host_info_t info, mach_msg_type_number_t* count) {
	static libsimple_once_t once_token = LIBSIMPLE_ONCE_INITIALIZER;
	static struct sysinfo cached_sysinfo;
	static libsimple_once_t core_count_once_token = LIBSIMPLE_ONCE_INITIALIZER;
	static uint32_t cached_core_count;

	if (host == HOST_NULL) {
		return KERN_INVALID_ARGUMENT;
	}

	switch (flavor) {
		case HOST_BASIC_INFO: {
			host_basic_info_t basic_info = (host_basic_info_t)info;

			// need at least enough space for the legacy structure
			if (*count < HOST_BASIC_INFO_OLD_COUNT) {
				return KERN_FAILURE;
			}

			libsimple_once(&once_token, cache_sysinfo, &cached_sysinfo);

			uint64_t memsize = __atomic_load_n(&configured_memory_size, __ATOMIC_RELAXED);
			if (memsize == 0) {
				memsize = cached_sysinfo.totalram * cached_sysinfo.mem_unit;
			}

			basic_info->memory_size = memsize;
			basic_info->cpu_type = dtape_host_cpu_type();
			basic_info->cpu_subtype = dtape_host_cpu_subtype();
			basic_info->max_cpus = sysconf(_SC_NPROCESSORS_CONF);
			basic_info->avail_cpus = sysconf(_SC_NPROCESSORS_ONLN);

			// if there's room for the modern structure, fill in some additional info
			if (*count >= HOST_BASIC_INFO_COUNT) {
				libsimple_once(&core_count_once_token, cache_core_count, &cached_core_count);

				basic_info->cpu_threadtype = CPU_THREADTYPE_NONE;

				if (cached_core_count != 0 && cached_core_count <= basic_info->avail_cpus) {
					basic_info->physical_cpu = cached_core_count;
					// offline CPUs have no topology information; assume they have
					// the same number of threads per core as the online ones
					basic_info->physical_cpu_max = (uint32_t)(((uint64_t)basic_info->max_cpus * cached_core_count) / basic_info->avail_cpus);
					if (basic_info->physical_cpu_max < basic_info->physical_cpu) {
						basic_info->physical_cpu_max = basic_info->physical_cpu;
					}
				} else {
					basic_info->physical_cpu = basic_info->avail_cpus;
					basic_info->physical_cpu_max = basic_info->max_cpus;
				}

				basic_info->logical_cpu = basic_info->avail_cpus;
				basic_info->logical_cpu_max = basic_info->max_cpus;

				basic_info->max_mem = memsize;

				*count = HOST_BASIC_INFO_COUNT;
			} else {
				*count = HOST_BASIC_INFO_OLD_COUNT;
			}

			return KERN_SUCCESS;
		}

		case HOST_PRIORITY_INFO: {
			// <copied from="xnu://7195.141.2/osfmk/kern/host.c">
			host_priority_info_t priority_info;

			if (*count < HOST_PRIORITY_INFO_COUNT) {
				return KERN_FAILURE;
			}

			priority_info = (host_priority_info_t)info;

			priority_info->kernel_priority = MINPRI_KERNEL;
			priority_info->system_priority = MINPRI_KERNEL;
			priority_info->server_priority = MINPRI_RESERVED;
			priority_info->user_priority = BASEPRI_DEFAULT;
			priority_info->depress_priority = DEPRESSPRI;
			priority_info->idle_priority = IDLEPRI;
			priority_info->minimum_priority = MINPRI_USER;
			priority_info->maximum_priority = MAXPRI_RESERVED;

			*count = HOST_PRIORITY_INFO_COUNT;

			return KERN_SUCCESS;
			// </copied>
		}

		case HOST_DEBUG_INFO_INTERNAL:
			return KERN_NOT_SUPPORTED;

		case HOST_PREFERRED_USER_ARCH: {
			host_preferred_user_arch_t user_arch_info;

			if (*count < HOST_PREFERRED_USER_ARCH_COUNT) {
				return KERN_FAILURE;
			}

			*count = HOST_PREFERRED_USER_ARCH_COUNT;

			user_arch_info = (void*)info;

			// TODO: check whether this is what ARM64 macOS returns
			user_arch_info->cpu_type = dtape_host_cpu_type();
			user_arch_info->cpu_subtype = dtape_host_cpu_subtype();

			return KERN_SUCCESS;
		};

		// Answers as XNU's
		// host_info() (duct-tape/xnu/osfmk/kern/host.c) gives them.
		case HOST_SCHED_INFO: {
			if (*count < HOST_SCHED_INFO_COUNT) {
				return KERN_FAILURE;
			}
			host_sched_info_t sched_info = (host_sched_info_t)info;
			// XNU: the initial quantum in ms (10 ms for the timeshare scheduler)
			sched_info->min_timeout = sched_info->min_quantum = 10;
			*count = HOST_SCHED_INFO_COUNT;
			return KERN_SUCCESS;
		}
		case HOST_RESOURCE_SIZES:
			if (*count < HOST_RESOURCE_SIZES_COUNT) {
				return KERN_FAILURE;
			}
			// XNU: "Fail until ledgers are implemented"
			return KERN_INVALID_ARGUMENT;
		case HOST_CAN_HAS_DEBUGGER: {
			if (*count < HOST_CAN_HAS_DEBUGGER_COUNT) {
				return KERN_FAILURE;
			}
			// debugging is allowed: Darling does not restrict it
			((host_can_has_debugger_info_t)info)->can_has_debugger = 1;
			*count = HOST_CAN_HAS_DEBUGGER_COUNT;
			return KERN_SUCCESS;
		}
		case HOST_VM_PURGABLE:
			if (*count < HOST_VM_PURGABLE_COUNT) {
				return KERN_FAILURE;
			}
			// no purgeable memory accounting: every queue is empty
			memset(info, 0, HOST_VM_PURGABLE_COUNT * sizeof(integer_t));
			*count = HOST_VM_PURGABLE_COUNT;
			return KERN_SUCCESS;

		case HOST_MACH_MSG_TRAP:
		case HOST_SEMAPHORE_TRAPS:
			*count = 0;
			return KERN_SUCCESS;

		default:
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t host_default_memory_manager(host_priv_t host_priv, memory_object_default_t* default_manager, memory_object_cluster_size_t cluster_size) {
	// guest-reachable through MIG. No default pager.
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t host_get_boot_info(host_priv_t host_priv, kernel_boot_info_t boot_info) {
	// guest-reachable (host_priv MIG). XNU copies PE_boot_args(): there are none.
	if (host_priv == HOST_PRIV_NULL) {
		return KERN_INVALID_HOST;
	}
	boot_info[0] = '\0';
	return KERN_SUCCESS;
};

kern_return_t host_get_UNDServer(host_priv_t host_priv, UNDServerRef* serverp) {
	// guest-reachable (host_priv MIG). No user notification daemon is registered.
	if (host_priv == HOST_PRIV_NULL) {
		return KERN_INVALID_HOST;
	}
	*serverp = IP_NULL;
	return KERN_SUCCESS;
};

kern_return_t host_set_UNDServer(host_priv_t host_priv, UNDServerRef server) {
	// guest-reachable through MIG. No user notification daemon.
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t host_lockgroup_info(host_t host, lockgroup_info_array_t* lockgroup_infop, mach_msg_type_number_t* lockgroup_infoCntp) {
	// guest-reachable through MIG. No lock group statistics.
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t host_reboot(host_priv_t host_priv, int options) {
	// guest-reachable through MIG. The container is not rebooted from inside.
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t host_security_create_task_token(host_security_t host_security, task_t parent_task, security_token_t sec_token, audit_token_t audit_token, host_priv_t host_priv, ledger_port_array_t ledger_ports, mach_msg_type_number_t num_ledger_ports, boolean_t inherit_memory, task_t* child_task) {
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t host_security_set_task_token(host_security_t host_security, task_t task, security_token_t sec_token, audit_token_t audit_token, host_priv_t host_priv) {
	// guest-reachable through MIG. Task tokens come from the process credentials (Uidgid RPC).
	dtape_stub_safe();
	return KERN_NOT_SUPPORTED;
};

kern_return_t host_virtual_physical_table_info(host_t host, hash_info_bucket_array_t* infop, mach_msg_type_number_t* countp) {
	// guest-reachable (mach_host MIG). XNU without MACH_VM_DEBUG answers this.
	return KERN_FAILURE;
};

// The page counts of vm_statistics(64) that Linux can tell us, in pages of the size guests see
// (mldr publishes the host's page size in the commpage, which vm_page_size comes from).
// Linux has no count of wired memory; its buffer memory (kernel block-device buffers) is the
// nearest thing and is reported as wired. Everything that is neither free nor buffers, page cache
// included, is reported as active. The inactive, speculative and compressor counts stay 0.
static void linux_vm_page_counts(natural_t* free_count, natural_t* active_count, natural_t* wire_count) {
	struct sysinfo si;
	if (sysinfo(&si) != 0) {
		return;
	}

	uint64_t mem_unit = si.mem_unit ? si.mem_unit : 1;
	uint64_t page_size = sysconf(_SC_PAGESIZE);
	uint64_t used = si.totalram - si.freeram;
	uint64_t buffers = si.bufferram < used ? si.bufferram : used;

	*free_count = (natural_t)(si.freeram * mem_unit / page_size);
	*active_count = (natural_t)((used - buffers) * mem_unit / page_size);
	*wire_count = (natural_t)(buffers * mem_unit / page_size);
};

kern_return_t host_statistics(host_t host, host_flavor_t flavor, host_info_t info, mach_msg_type_number_t* count) {
	switch (flavor) {
		case HOST_VM_INFO: {
			vm_statistics_t stat32 = (vm_statistics_t)info;

			if (*count < HOST_VM_INFO_REV0_COUNT) {
				return KERN_FAILURE;
			}

			mach_msg_type_number_t returned_count = *count;
			if (returned_count > HOST_VM_INFO_COUNT) {
				returned_count = HOST_VM_INFO_COUNT;
			}
			memset(stat32, 0, returned_count * sizeof(integer_t));
			*count = returned_count;

			linux_vm_page_counts(&stat32->free_count, &stat32->active_count, &stat32->wire_count);

			return KERN_SUCCESS;
		}

		case HOST_CPU_LOAD_INFO: {
			host_cpu_load_info_t load_info = (host_cpu_load_info_t)info;
			uint32_t ticks[4];

			if (*count < HOST_CPU_LOAD_INFO_COUNT) {
				return KERN_FAILURE;
			}

			if (!dtape_cpu_load_ticks(-1, ticks, NULL)) {
				return KERN_FAILURE;
			}

			load_info->cpu_ticks[CPU_STATE_USER] = ticks[CPU_STATE_USER];
			load_info->cpu_ticks[CPU_STATE_SYSTEM] = ticks[CPU_STATE_SYSTEM];
			load_info->cpu_ticks[CPU_STATE_IDLE] = ticks[CPU_STATE_IDLE];
			load_info->cpu_ticks[CPU_STATE_NICE] = ticks[CPU_STATE_NICE];

			*count = HOST_CPU_LOAD_INFO_COUNT;

			return KERN_SUCCESS;
		}

		// guest-reachable (host_statistics MIG); the default case aborted the server
		case HOST_LOAD_INFO: {
			if (*count < HOST_LOAD_INFO_COUNT) {
				return KERN_FAILURE;
			}
			host_load_info_t load_info = (host_load_info_t)info;
			struct sysinfo si;
			long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
			if (sysinfo(&si) < 0) {
				memset(&si, 0, sizeof(si));
			}
			if (ncpu < 1) {
				ncpu = 1;
			}
			for (int i = 0; i < 3; i++) {
				// Linux: 16-bit fixed point; Darwin: LOAD_SCALE (1000)
				uint64_t load = ((uint64_t)si.loads[i] * LOAD_SCALE) >> 16;
				uint64_t cap = (uint64_t)ncpu * LOAD_SCALE;
				load_info->avenrun[i] = (integer_t)load;
				load_info->mach_factor[i] = (integer_t)(load < cap ? cap - load : 0);
			}
			*count = HOST_LOAD_INFO_COUNT;
			return KERN_SUCCESS;
		}

		default:
			// XNU: an unknown flavor (HOST_EXPIRED_TASK_INFO is host_statistics64's)
			return KERN_INVALID_ARGUMENT;
	}
};

kern_return_t vm_stats(void* info, unsigned int* count) {
	vm_statistics64_t stat = (vm_statistics64_t)info;

	// like XNU: answer in the newest revision that fits into the caller's buffer
	if (*count < HOST_VM_INFO64_REV0_COUNT)
		return (KERN_FAILURE);

	*count = *count >= HOST_VM_INFO64_REV1_COUNT ? HOST_VM_INFO64_REV1_COUNT : HOST_VM_INFO64_REV0_COUNT;
	memset(stat, 0, *count * sizeof(integer_t));

	linux_vm_page_counts(&stat->free_count, &stat->active_count, &stat->wire_count);

	return KERN_SUCCESS;
};
