/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/code-signing.hpp>
#include <darlingserver/container-enrollment.hpp>

#include <cerrno>
#include <charconv>
#include <climits>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <memory>
#include <pwd.h>
#include <set>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

using namespace DarlingServer::ContainerEnrollment;

Descriptor::~Descriptor() {
	if (_fd >= 0) {
		close(_fd);
	}
}

Descriptor::Descriptor(Descriptor&& other) noexcept: _fd(std::exchange(other._fd, -1)) {}

Descriptor& Descriptor::operator=(Descriptor&& other) noexcept {
	if (this != &other) {
		Descriptor previous(std::exchange(_fd, std::exchange(other._fd, -1)));
	}
	return *this;
}

namespace {
	constexpr size_t maxRecordSize = 4096;
	constexpr size_t maxRecords = 1024;

	bool protectedDirectory(int fd) {
		struct stat st;
		return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 0022);
	}

	// Walk on pinned descriptors, checking each ancestor before using it as a
	// starting point. openat(O_NOFOLLOW) rejects both symlinks and magic links.
	Descriptor directoryBelow(int parent, std::string_view path) {
		Descriptor dir(fcntl(parent, F_DUPFD_CLOEXEC, 3));
		if (!dir || !protectedDirectory(dir.get())) {
			return Descriptor();
		}
		while (!path.empty()) {
			size_t separator = path.find('/');
			auto part = path.substr(0, separator);
			if (part.empty() || part == "." || part == ".." || part.size() > NAME_MAX) {
				return Descriptor();
			}
			dir = Descriptor(openat(dir.get(), std::string(part).c_str(),
				O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW));
			if (!dir || !protectedDirectory(dir.get())) {
				return Descriptor();
			}
			if (separator == path.npos) {
				break;
			}
			path.remove_prefix(separator + 1);
		}
		return dir;
	}

	bool identifierIsValid(std::string_view name) {
		return !name.empty() && name.size() < sizeof(dserver_cs_state_t::identifier) && name.size() <= NAME_MAX
			&& name != "." && name != ".."
			&& name.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_") == name.npos;
	}

	template<typename T>
	bool number(std::string_view value, T& result, int base = 10) {
		if (value.empty()) {
			return false;
		}
		auto converted = std::from_chars(value.data(), value.data() + value.size(), result, base);
		return converted.ec == std::errc() && converted.ptr == value.data() + value.size();
	}

	bool reservedId(uint64_t id) {
		return id == 0 || id == 65534 || id >= UINT32_MAX;
	}

	bool availableIds(uid_t uid, gid_t gid) {
		char buffer[16384];
		struct passwd pw, *foundUser;
		struct group gr, *foundGroup;
		return getpwuid_r(uid, &pw, buffer, sizeof(buffer), &foundUser) == 0 && !foundUser
			&& getgrgid_r(gid, &gr, buffer, sizeof(buffer), &foundGroup) == 0 && !foundGroup;
	}

	Descriptor regularBelow(int parent, const std::string& name, struct stat& st) {
		Descriptor file(openat(parent, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK | O_NOFOLLOW));
		if (!file || fstat(file.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0
				|| (st.st_mode & (0022 | S_ISUID | S_ISGID))) {
			return Descriptor();
		}
		return file;
	}

	struct Input {
		uid_t uid = 0;
		gid_t gid = 0;
		uid_t guestUid = 0;
		uint64_t sliceOffset = 0;
		std::array<uint8_t, DSERVER_CS_CDHASH_LEN> cdhash = {};
		std::string executable;
	};

	bool readInput(int parent, const std::string& name, Input& input) {
		struct stat st;
		auto fd = regularBelow(parent, name, st);
		if (!fd || st.st_size <= 0 || static_cast<uint64_t>(st.st_size) > maxRecordSize) {
			return false;
		}
		std::string content(static_cast<size_t>(st.st_size), '\0');
		size_t received = 0;
		while (received < content.size()) {
			ssize_t count = ::read(fd.get(), content.data() + received, content.size() - received);
			if (count < 0 && errno == EINTR) {
				continue;
			}
			if (count <= 0) {
				return false;
			}
			received += static_cast<size_t>(count);
		}
		if (content.find('\0') != content.npos || content.back() != '\n') {
			return false;
		}
		// Fixed v1 fields prevent duplicates and unknown policy from being ignored.
		std::string_view remaining(content);
		auto field = [&remaining](std::string_view label) -> std::string_view {
			size_t end = remaining.find('\n');
			if (end == remaining.npos || remaining.substr(0, label.size()) != label) {
				return {};
			}
			auto value = remaining.substr(label.size(), end - label.size());
			remaining.remove_prefix(end + 1);
			return value;
		};
		if (field("version=") != "1" || !number(field("uid="), input.uid) || reservedId(input.uid)
				|| !number(field("gid="), input.gid) || reservedId(input.gid)
				|| !number(field("guest_uid="), input.guestUid) || reservedId(input.guestUid)
				|| !number(field("slice_offset="), input.sliceOffset)) {
			return false;
		}
		auto hash = field("cdhash=");
		auto executable = field("executable=");
		if (hash.size() != input.cdhash.size() * 2 || executable.empty()
				|| executable.find_first_of("\t\r") != executable.npos
				|| executable.find("//") != executable.npos || !remaining.empty()) {
			return false;
		}
		for (size_t i = 0; i < input.cdhash.size(); ++i) {
			if (!number(hash.substr(i * 2, 2), input.cdhash[i], 16)) {
				return false;
			}
		}
		input.executable = executable;
		return true;
	}

	std::optional<Input> findRecord(int root, const std::string& identifier, std::string& error) {
		auto records = directoryBelow(root, "records");
		if (!records) {
			error = "enrollment records directory is not protected";
			return {};
		}
		int listFd = fcntl(records.get(), F_DUPFD_CLOEXEC, 3);
		DIR* raw = listFd < 0 ? nullptr : fdopendir(listFd);
		if (!raw) {
			if (listFd >= 0) {
				close(listFd);
			}
			error = "cannot read enrollment directory";
			return {};
		}
		std::unique_ptr<DIR, int(*)(DIR*)> list(raw, closedir);
		std::set<uid_t> users;
		std::set<gid_t> groups;
		std::optional<Input> selected;
		for (;;) {
			errno = 0;
			dirent* entry = readdir(list.get());
			if (!entry) {
				if (errno != 0) {
					error = "cannot read enrollment directory";
					return {};
				}
				break;
			}
			std::string name(entry->d_name);
			if (name == "." || name == "..") {
				continue;
			}
			Input input;
			if (users.size() >= maxRecords || !identifierIsValid(name)
					|| !readInput(records.get(), name, input)) {
				error = "invalid enrollment record";
				return {};
			}
			if (!users.insert(input.uid).second || !groups.insert(input.gid).second) {
				error = "enrollments reuse a host UID or GID";
				return {};
			}
			if (name == identifier) {
				selected = std::move(input);
			}
		}
		if (!selected) {
			error = "no matching enrollment";
		}
		return selected;
	}
}

Descriptor DarlingServer::ContainerEnrollment::openRuntime(const std::string& path, const std::string& identifier) {
	if (getuid() != 0 || geteuid() != 0 || path.size() < 2 || path.front() != '/' || path.back() == '/'
			|| path.find('\0') != path.npos || !identifierIsValid(identifier)) {
		return Descriptor();
	}
	Descriptor host(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	auto root = directoryBelow(host.get(), std::string_view(path).substr(1));
	return directoryBelow(root.get(), "runtime/" + identifier);
}

std::optional<Record> DarlingServer::ContainerEnrollment::read(const std::string& path, const std::string& identifier,
		std::string& error) {
	error.clear();
	if (getuid() != 0 || geteuid() != 0 || path.size() < 2 || path.front() != '/' || path.back() == '/'
			|| path.find('\0') != path.npos || !identifierIsValid(identifier)) {
		error = "enrollment requires the host administrator and a valid record name";
		return {};
	}
	Descriptor host(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	auto root = directoryBelow(host.get(), std::string_view(path).substr(1));
	if (!root) {
		error = "enrollment root or its ancestors are not protected";
		return {};
	}
	auto input = findRecord(root.get(), identifier, error);
	if (!input) {
		return {};
	}
	if (!availableIds(input->uid, input->gid)) {
		error = "enrollment requires unused host UID and GID";
		return {};
	}
	auto bundle = directoryBelow(root.get(), "apps/" + identifier + ".app");
	auto slash = input->executable.find_last_of('/');
	auto filename = slash == std::string::npos ? input->executable : input->executable.substr(slash + 1);
	// The relative executable always starts inside Contents/MacOS.
	if (!bundle || slash == std::string::npos || input->executable.compare(0, 15, "Contents/MacOS/") != 0
			|| filename.empty() || filename == "." || filename == "..") {
		error = "invalid enrolled bundle or executable path";
		return {};
	}
	auto executableDirectory = directoryBelow(bundle.get(), std::string_view(input->executable).substr(0, slash));
	struct stat executableStat;
	auto executable = regularBelow(executableDirectory.get(), filename, executableStat);
	if (!executable || !(executableStat.st_mode & S_IXOTH)) {
		error = "enrolled executable is not a protected executable file";
		return {};
	}
	const auto image = CodeSigning::verifyImage(executable.get(), input->sliceOffset, CodeSigning::Checks::Enforce, {});
	if (image.state.status != dserver_cs_status_valid || identifier != image.state.identifier
			|| std::memcmp(image.state.cdhash, input->cdhash.data(), input->cdhash.size()) != 0) {
		error = "enrolled executable does not match the approved signing identity";
		return {};
	}
	auto dataRoot = directoryBelow(root.get(), "data");
	if (!dataRoot) {
		error = "enrollment Data root is not protected";
		return {};
	}
	Descriptor data(openat(dataRoot.get(), identifier.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	struct stat dataStat;
	if (!data || fstat(data.get(), &dataStat) != 0 || !S_ISDIR(dataStat.st_mode) || dataStat.st_uid != input->uid || dataStat.st_gid != input->gid
			|| (dataStat.st_mode & 07777) != 0700) {
		error = "enrolled Data must be accessible only to its assigned UID and GID";
		return {};
	}
	return Record{identifier, input->uid, input->gid, input->guestUid, input->sliceOffset, input->cdhash,
		std::move(bundle), std::move(executable), std::move(data), std::move(input->executable)};
}
