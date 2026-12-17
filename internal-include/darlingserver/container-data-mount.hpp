/* Copyright (C) 2026 Lubos Dolezel */
#ifndef DARLINGSERVER_CONTAINER_DATA_MOUNT_HPP
#define DARLINGSERVER_CONTAINER_DATA_MOUNT_HPP

#include <darlingserver/container-enrollment.hpp>

namespace DarlingServer::ContainerEnrollment {
	class PrivateMountNamespace {
		Descriptor _namespace;
		Descriptor _dataTree;
		uid_t _uid;
		gid_t _gid;

		PrivateMountNamespace(Descriptor fd, Descriptor dataTree, uid_t uid, gid_t gid);

	public:
		// Call in the supervisor's single-threaded boot child before composing
		// the guest filesystem. Abort that child on failure.
		static std::optional<PrivateMountNamespace> enter(const Record& enrollment, std::string& error);

		// The coordinator supplies a protected directory from the composed
		// guest in this namespace. Its Data child is a root-owned placeholder.
		bool mountData(int anchor, std::string& error);
	};
}

#endif
