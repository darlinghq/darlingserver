/* Copyright (C) 2026 Lubos Dolezel */
#ifndef DARLINGSERVER_CONTAINER_STARTUP_HPP
#define DARLINGSERVER_CONTAINER_STARTUP_HPP

#include <darlingserver/container-data-mount.hpp>

#include <vector>

namespace DarlingServer::ContainerEnrollment {
	class StartupImage {
		friend class Startup;
		friend class FirstCheckin;

		Descriptor _executable;
		Descriptor _data;
		Descriptor _mountNamespace;
		Descriptor _bundle;
		std::string _executablePath;
		std::vector<uint8_t> _launchRequirement;
		uint64_t _sliceOffset;
		std::string _identifier;
		uid_t _uid;
		gid_t _gid;
		uid_t _guestUid;

		StartupImage(Descriptor executable, Descriptor data, Descriptor mountNamespace, Descriptor bundle,
			std::string executablePath,
			std::vector<uint8_t> launchRequirement, uint64_t sliceOffset, std::string identifier,
			uid_t uid, gid_t gid, uid_t guestUid);

	public:
		int executable() const { return _executable.get(); }
		int data() const { return _data.get(); }
		int bundle() const { return _bundle.get(); }
		const std::string& executablePath() const { return _executablePath; }
		const std::vector<uint8_t>& launchRequirement() const { return _launchRequirement; }
		uint64_t sliceOffset() const { return _sliceOffset; }
		const std::string& identifier() const { return _identifier; }
		uid_t hostUid() const { return _uid; }
		gid_t hostGid() const { return _gid; }
		uid_t guestUid() const { return _guestUid; }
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
