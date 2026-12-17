/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/code-signing.hpp>
#include <darlingserver/container-startup.hpp>
#include <darlingserver/launch-requirement.h>

#include <cerrno>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::ContainerEnrollment {
	Descriptor sealStartupExecutable(int source, std::string& error) {
		error.clear();
		struct stat st;
		constexpr uint64_t snapshotLimit = 2ull * 1024 * 1024 * 1024;
		if (fstat(source, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > snapshotLimit) {
			error = "enrolled executable is outside the snapshot limits";
			return Descriptor();
		}
		Descriptor snapshot(memfd_create("darling-enrolled-image", MFD_CLOEXEC | MFD_ALLOW_SEALING));
		if (!snapshot) {
			error = "cannot create the enrolled executable snapshot";
			return Descriptor();
		}
		off_t offset = 0;
		while (offset < st.st_size) {
			ssize_t copied = sendfile(snapshot.get(), source, &offset, static_cast<size_t>(st.st_size - offset));
			if (copied < 0 && errno == EINTR) {
				continue;
			}
			if (copied <= 0) {
				error = "cannot copy the enrolled executable into the snapshot";
				return Descriptor();
			}
		}
		if (fcntl(snapshot.get(), F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE) != 0
				|| lseek(snapshot.get(), 0, SEEK_SET) != 0) {
			error = "cannot seal the enrolled executable snapshot";
			return Descriptor();
		}
		return snapshot;
	}

	bool verifyStartupExecutable(const Record& enrollment, int sealedFd,
			std::vector<uint8_t>& requirement, std::string& error) {
		error.clear();
		requirement.clear();
		if (enrollment.identifier.empty() || enrollment.identifier.size() >= DSERVER_CS_IDENTIFIER_MAX) {
			error = "invalid enrolled signing identifier";
			return false;
		}

		std::vector<uint8_t> bytes{DSERVER_LAUNCH_REQUIREMENT_VERSION, DSERVER_LAUNCH_REQUIREMENT_ALL};
		auto append = [&](uint8_t fact, const auto& value) {
			auto word = [&](size_t count) {
				bytes.push_back(static_cast<uint8_t>(count >> 8));
				bytes.push_back(static_cast<uint8_t>(count));
			};
			bytes.push_back(fact);
			word(value.size() + 2);
			word(value.size());
			bytes.insert(bytes.end(), value.begin(), value.end());
		};
		append(DSERVER_LAUNCH_FACT_IDENTIFIER, enrollment.identifier);
		append(DSERVER_LAUNCH_FACT_CDHASH, enrollment.cdhash);

		CodeSigning::Image image;
		if (CodeSigning::verifyLaunchImage(sealedFd, enrollment.sliceOffset,
				{bytes.data(), bytes.size()}, {}, image) != 0) {
			error = "sealed executable does not satisfy the enrolled launch requirement";
			return false;
		}
		requirement = std::move(bytes);
		return true;
	}

	StartupImage::StartupImage(Descriptor executable, Descriptor data, Descriptor mountNamespace, Descriptor bundle,
			std::string executablePath,
			std::vector<uint8_t> launchRequirement, uint64_t sliceOffset, std::string identifier,
			uid_t uid, gid_t gid, uid_t guestUid):
		_executable(std::move(executable)), _data(std::move(data)), _mountNamespace(std::move(mountNamespace)),
		_bundle(std::move(bundle)), _executablePath(std::move(executablePath)),
		_launchRequirement(std::move(launchRequirement)), _sliceOffset(sliceOffset), _identifier(std::move(identifier)),
		_uid(uid), _gid(gid), _guestUid(guestUid) {}

	Startup::Startup(Record enrollment, PrivateMountNamespace mounts, Descriptor sealedExecutable,
			std::vector<uint8_t> requirement):
		_enrollment(std::move(enrollment)), _mounts(std::move(mounts)), _sealedExecutable(std::move(sealedExecutable)),
		_requirement(std::move(requirement)) {}

	std::optional<Startup> Startup::prepare(Record enrollment, std::string& error) {
		auto executable = sealStartupExecutable(enrollment.executable.get(), error);
		if (!executable) {
			return {};
		}
		std::vector<uint8_t> requirement;
		if (!verifyStartupExecutable(enrollment, executable.get(), requirement, error)) {
			return {};
		}
		auto mounts = PrivateMountNamespace::enter(enrollment, error);
		if (!mounts) {
			return {};
		}
		return Startup(std::move(enrollment), std::move(*mounts), std::move(executable), std::move(requirement));
	}

	std::optional<StartupImage> Startup::complete(int anchor, std::string& error) {
		if (!_mounts.mountData(anchor, error)) {
			return {};
		}
		Descriptor visible(openat(anchor, "Data", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		struct stat mounted, enrolled;
		if (!visible || fstat(visible.get(), &mounted) != 0 || fstat(_enrollment.data.get(), &enrolled) != 0
				|| mounted.st_dev != enrolled.st_dev || mounted.st_ino != enrolled.st_ino
				|| mounted.st_uid != _enrollment.uid || mounted.st_gid != _enrollment.gid
				|| (mounted.st_mode & 07777) != 0700) {
			error = "mounted Data does not match the protected enrollment";
			return {};
		}
		Descriptor mountNamespace(open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC));
		if (!mountNamespace) {
			error = "cannot pin the enrolled mount namespace";
			return {};
		}
		return StartupImage{std::move(_sealedExecutable), std::move(visible), std::move(mountNamespace), std::move(_enrollment.bundle), std::move(_enrollment.executablePath), std::move(_requirement),
			_enrollment.sliceOffset, std::move(_enrollment.identifier), _enrollment.uid, _enrollment.gid,
			_enrollment.guestUid};
	}
}
