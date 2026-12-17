/* Copyright (C) 2026 Lubos Dolezel */
#ifndef DARLINGSERVER_CONTAINER_ENROLLMENT_HPP
#define DARLINGSERVER_CONTAINER_ENROLLMENT_HPP

#include <darlingserver/rpc-supplement.h>

#include <array>
#include <optional>
#include <string>
#include <sys/types.h>

namespace DarlingServer::ContainerEnrollment {
	class Descriptor {
		int _fd = -1;
	public:
		explicit Descriptor(int fd = -1): _fd(fd) {}
		~Descriptor();
		Descriptor(Descriptor&& other) noexcept;
		Descriptor& operator=(Descriptor&& other) noexcept;
		Descriptor(const Descriptor&) = delete;
		Descriptor& operator=(const Descriptor&) = delete;
		int get() const { return _fd; }
		explicit operator bool() const { return _fd >= 0; }
	};

	struct Record {
		std::string identifier;
		uid_t uid;
		gid_t gid;
		uid_t guestUid;
		uint64_t sliceOffset;
		std::array<uint8_t, DSERVER_CS_CDHASH_LEN> cdhash;
		Descriptor bundle;
		Descriptor executable;
		Descriptor data;
		std::string executablePath = {};
	};

	// Only call this from the host authority. Paths below the registry are opened
	// by descriptor. The returned descriptors confer no launch or broker grant.
	// Opens a deliberately assembled runtime under the same protected root
	// as the enrollment. It has no application-controlled path parameters.
	Descriptor openRuntime(const std::string& root, const std::string& identifier);
	std::optional<Record> read(const std::string& root, const std::string& identifier, std::string& error);
}

#endif
