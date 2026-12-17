/* Copyright (C) 2026 Lubos Dolezel */
#ifndef DARLINGSERVER_CONTAINER_STARTUP_HPP
#define DARLINGSERVER_CONTAINER_STARTUP_HPP

#include <darlingserver/container-data-mount.hpp>

#include <vector>

namespace DarlingServer::ContainerEnrollment {
	struct StartupImage {
		Descriptor executable;
		Descriptor data;
		std::vector<uint8_t> launchRequirement;
		uint64_t sliceOffset;
		std::string identifier;
		uid_t uid;
		gid_t gid;
		uid_t guestUid;
	};

	class Startup {
		Record _enrollment;
		PrivateMountNamespace _mounts;
		Descriptor _sealedExecutable;
		std::vector<uint8_t> _requirement;

		Startup(Record enrollment, PrivateMountNamespace mounts, Descriptor sealedExecutable,
			std::vector<uint8_t> requirement);

	public:
		// Call in the host supervisor's single-threaded boot process before
		// composing the isolated guest. Abandon the boot process on failure.
		static std::optional<Startup> prepare(Record enrollment, std::string& error);

		// The launch receipt is released only after the mount is attached in
		// this boot's private view. It is not a process or ContainerManager grant.
		std::optional<StartupImage> complete(int anchor, std::string& error);
	};

	// Shared with the supervisor tests. Checks the same exact launch predicate
	// the normal process-registration verifier will enforce on these bytes.
	bool verifyStartupExecutable(const Record& enrollment, int sealedFd,
		std::vector<uint8_t>& requirement, std::string& error);
	Descriptor sealStartupExecutable(int source, std::string& error);
}

#endif
