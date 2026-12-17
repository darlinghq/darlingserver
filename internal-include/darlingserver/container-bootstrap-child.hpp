/* Copyright (C) 2026 Lubos Dolezel */
#ifndef DARLINGSERVER_CONTAINER_BOOTSTRAP_CHILD_HPP
#define DARLINGSERVER_CONTAINER_BOOTSTRAP_CHILD_HPP

#include <darlingserver/container-startup.hpp>

namespace DarlingServer::ContainerEnrollment {
	class FirstCheckin;
	class BootstrapChild {
		pid_t _pid;
		Descriptor _control;

		BootstrapChild(pid_t pid, Descriptor control);

	public:
		BootstrapChild(const BootstrapChild&) = delete;
		BootstrapChild& operator=(const BootstrapChild&) = delete;
		BootstrapChild(BootstrapChild&& other) noexcept;
		~BootstrapChild();

		// In the administrator's single-threaded supervisor, after the
		// approved Data view is complete, create and park one PID-1 child.
		static std::optional<BootstrapChild> park(const StartupImage& startup, int guestRoot, std::string& error);

		pid_t pid() const { return _pid; }

		// Only release after the server has armed this child and bound its socket.
		bool release(const FirstCheckin& gate, std::string& error);
	};
}

#endif
