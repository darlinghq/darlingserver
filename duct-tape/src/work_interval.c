/* SPDX-License-Identifier: GPL-3.0-only */
/* Copyright (C) 2026 Lubos Dolezel */

#include <darlingserver/duct-tape.h>
#include <darlingserver/rpc-supplement.h>
#include <kern/ipc_tt.h>
#include <kern/thread.h>
#include <kern/work_interval.h>
#include <mach/mach_port.h>
#include <sys/errno.h>
#include <sys/systm.h>
#include <sys/work_interval.h>

static int create_interval(user_addr_t address, uint64_t length)
{
	struct work_interval_create_params params;
	if (!address || length < sizeof(params)) {
		return EINVAL;
	}
	if (copyin(address, &params, sizeof(params))) {
		return EFAULT;
	}

	uint32_t flags = params.wicp_create_flags;
	uint32_t type = flags & WORK_INTERVAL_TYPE_MASK;
	/*
	 * As macOS 27 answers a process without the work-interval entitlement:
	 * CA_CLIENT, the frame-pacing interval UIKit and AppKit create for every app
	 * (UIKit throws "Failed to create work interval" when it fails), needs no
	 * entitlement and takes no UNRESTRICTED. Every other type is restricted unless
	 * created UNRESTRICTED, which only grouped DEFAULT and COREAUDIO intervals take.
	 */
	if (type == WORK_INTERVAL_TYPE_CA_CLIENT) {
		if (flags & WORK_INTERVAL_FLAG_UNRESTRICTED) {
			return EINVAL;
		}
	} else if (!(flags & WORK_INTERVAL_FLAG_UNRESTRICTED)) {
		/* Restricted workloads require the process's work-interval entitlement. */
		return EPERM;
	} else if ((type == WORK_INTERVAL_TYPE_DEFAULT && !(flags & WORK_INTERVAL_FLAG_GROUP)) ||
	           (type != WORK_INTERVAL_TYPE_DEFAULT && type != WORK_INTERVAL_TYPE_COREAUDIO)) {
		return EINVAL;
	}
	/*
	 * CONFIG_SCHED_AUTO_JOIN's checks, as on macOS on Apple silicon: auto join only
	 * for grouped CoreAudio intervals, deferred finish only with auto join. This
	 * scheduler is built without auto join, so a valid request is kept in the
	 * interval's flags and does nothing more, as on a kernel without it.
	 */
	if ((flags & WORK_INTERVAL_FLAG_ENABLE_AUTO_JOIN) &&
	    (type != WORK_INTERVAL_TYPE_COREAUDIO || !(flags & WORK_INTERVAL_FLAG_GROUP))) {
		return EINVAL;
	}
	if ((flags & WORK_INTERVAL_FLAG_ENABLE_DEFERRED_FINISH) &&
	    !(flags & WORK_INTERVAL_FLAG_ENABLE_AUTO_JOIN)) {
		return EINVAL;
	}

	struct kern_work_interval_create_args create = { .wica_create_flags = flags };
	thread_t thread = current_thread();
	kern_return_t result = kern_work_interval_create(thread, &create);
	if (result == KERN_FAILURE) {
		return EALREADY;
	}
	if (result == KERN_RESOURCE_SHORTAGE) {
		return ENOMEM;
	}
	if (result != KERN_SUCCESS) {
		return EINVAL;
	}

	params = (struct work_interval_create_params) {
		.wicp_id = create.wica_id,
		.wicp_port = create.wica_port,
		.wicp_create_flags = create.wica_create_flags,
	};
	if (copyout(&params, address, sizeof(params))) {
		if (MACH_PORT_VALID(create.wica_port)) {
			mach_port_deallocate(current_space(), create.wica_port);
		} else {
			kern_work_interval_destroy(thread, create.wica_id);
		}
		return EFAULT;
	}
	return 0;
}

static int notify_interval(uint64_t interval, user_addr_t address, uint64_t length)
{
	struct work_interval_notification notification;
	if (!interval || !address || length < sizeof(notification)) {
		return EINVAL;
	}
	if (copyin(address, &notification, sizeof(notification))) {
		return EFAULT;
	}

	struct kern_work_interval_args args = {
		.work_interval_id = interval,
		.start = notification.start,
		.finish = notification.finish,
		.deadline = notification.deadline,
		.next_start = notification.next_start,
		.notify_flags = notification.notify_flags,
		.create_flags = notification.create_flags,
	};
	return kern_work_interval_notify(current_thread(), &args) == KERN_SUCCESS ? 0 : EINVAL;
}

static int get_interval_flags(mach_port_name_t port, user_addr_t address, uint64_t length)
{
	struct work_interval_create_params params = { .wicp_port = port };
	if (!address || length < sizeof(params) || !MACH_PORT_VALID(port)) {
		return EINVAL;
	}
	if (kern_work_interval_get_flags_from_port(port, &params.wicp_create_flags) != KERN_SUCCESS) {
		return EINVAL;
	}
	return copyout(&params, address, sizeof(params)) ? EFAULT : 0;
}

int dtape_work_interval_ctl(uint32_t operation, uint64_t interval, uint64_t argument, uint64_t length)
{
	switch (operation) {
	case WORK_INTERVAL_OPERATION_CREATE2:
		return interval ? EINVAL : create_interval(argument, length);
	case WORK_INTERVAL_OPERATION_GET_FLAGS:
		return get_interval_flags((mach_port_name_t)interval, argument, length);
	case WORK_INTERVAL_OPERATION_DESTROY:
		if (argument || !interval) {
			return EINVAL;
		}
		return kern_work_interval_destroy(current_thread(), interval) == KERN_SUCCESS ? 0 : EINVAL;
	case WORK_INTERVAL_OPERATION_NOTIFY:
		return notify_interval(interval, argument, length);
	case WORK_INTERVAL_OPERATION_JOIN:
		if (argument) {
			return EINVAL;
		}
		return kern_work_interval_join(current_thread(), (mach_port_name_t)interval) == KERN_SUCCESS ? 0 : EINVAL;
	default:
		return ENOTSUP;
	}
}

int dtape_work_interval_instance(uint32_t phase, uint64_t interval, uint64_t start, uint64_t deadline,
                                uint64_t finish, uint64_t complexity)
{
	if (!interval || phase < dserver_work_interval_start || phase > dserver_work_interval_finish) {
		return EINVAL;
	}

	struct kern_work_interval_args args = {
		.work_interval_id = interval,
		.start = start,
		.finish = finish,
		.deadline = deadline,
		.phase = phase,
		.complexity = complexity,
	};
	kern_return_t result = kern_work_interval_notify(current_thread(), &args);
	/* A detached update or finish is harmless on macOS. The kernel still
	 * rejects the notification itself if the caller does not own and belong
	 * to the interval. */
	if (result == KERN_SUCCESS ||
	    (result == KERN_INVALID_ARGUMENT && phase != dserver_work_interval_start)) {
		return 0;
	}
	return EINVAL;
}
