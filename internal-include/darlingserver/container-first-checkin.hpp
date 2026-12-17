/* Copyright (C) 2026 Lubos Dolezel */
#ifndef DARLINGSERVER_CONTAINER_FIRST_CHECKIN_HPP
#define DARLINGSERVER_CONTAINER_FIRST_CHECKIN_HPP

#include <darlingserver/container-startup.hpp>

#include <functional>
#include <memory>
#include <mutex>
#include <string_view>

namespace DarlingServer::ContainerEnrollment {
	class FirstCheckin {
		StartupImage _startup;
		const pid_t _pid;
		const uint32_t _architecture;
		Descriptor _pidfd;
		Descriptor _guestRoot;
		mutable std::mutex _mutex;
		std::optional<uint64_t> _boundProcess;

		FirstCheckin(StartupImage startup, pid_t pid, uint32_t architecture, Descriptor pidfd, Descriptor guestRoot);
		bool live() const;

	public:
		// Arm while the supervisor-owned child is still blocked before mldr.
		// Consume the receipt only after validating the child.
		static std::unique_ptr<FirstCheckin> arm(StartupImage&& startup, pid_t pid, uint32_t architecture,
			int guestRoot, std::string& error);

		bool readyFor(pid_t peerPid) const;

		bool accepts(pid_t peerPid, uid_t peerUid, gid_t peerGid, bool initialCheckin,
			pid_t guestPid, pid_t guestTid, uint32_t architecture) const;

		bool acceptsProcess(pid_t peerPid, uint64_t processIdentity) const;
		int lookupData(pid_t peerPid, uint64_t processIdentity, std::string_view identifier, uid_t& guestUid) const;
		bool bind(pid_t peerPid, uint64_t processIdentity, const std::function<bool(const StartupImage&)>& install);
	};
}

#endif
