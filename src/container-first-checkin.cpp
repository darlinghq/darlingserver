/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/container-first-checkin.hpp>

#include <fcntl.h>
#include <fstream>
#include <linux/openat2.h>
#include <poll.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::ContainerEnrollment {
	namespace {
		bool sameFile(int a, int b) {
			struct stat first, second;
			return fstat(a, &first) == 0 && fstat(b, &second) == 0
				&& first.st_dev == second.st_dev && first.st_ino == second.st_ino;
		}

		bool absentAt(int parent, const char* name) {
			struct stat st;
			return fstatat(parent, name, &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
		}

		// The first supervisor mode requires a real kernel guest root.
		// Open individual directories without following guest symlinks.
		bool privateGuestRoot(int root) {
			struct stat st;
			if (fstat(root, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022)) {
				return false;
			}
			Descriptor host(open("/", O_PATH | O_DIRECTORY | O_CLOEXEC));
			if (!host || sameFile(root, host.get())) {
				return false;
			}
			Descriptor volumes(openat(root, "Volumes", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
			if (volumes ? !absentAt(volumes.get(), "SystemRoot") : errno != ENOENT) {
				return false;
			}
			Descriptor usr(openat(root, "usr", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
			if (!usr) {
				return errno == ENOENT;
			}
			Descriptor libexec(openat(usr.get(), "libexec", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
			return libexec ? absentAt(libexec.get(), "shellspawn") : errno == ENOENT;
		}

		bool exposesApprovedData(int root, int expectedData) {
			struct open_how how = {};
			how.flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
			how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
			Descriptor data(static_cast<int>(syscall(SYS_openat2, root,
				"private/var/db/darling/container-data/Data", &how, sizeof(how))));
			return data && sameFile(data.get(), expectedData);
		}

		bool setupMatches(pid_t pid, int mountNamespace, int guestRoot, int data) {
			std::string proc = "/proc/" + std::to_string(pid);
			Descriptor actual(open((proc + "/ns/mnt").c_str(), O_RDONLY | O_CLOEXEC));
			Descriptor root(open((proc + "/root").c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
			if (!actual || !sameFile(mountNamespace, actual.get()) || !root
					|| !sameFile(guestRoot, root.get()) || !privateGuestRoot(guestRoot) || !exposesApprovedData(guestRoot, data)) {
				return false;
			}
			std::ifstream status(proc + "/status");
			std::string line;
			while (std::getline(status, line)) {
				if (line.compare(0, 6, "NSpid:") == 0) {
					std::istringstream values(line.substr(6));
					pid_t first = -1, last = -1;
					if (!(values >> first) || first != pid) {
						return false;
					}
					for (pid_t value; values >> value;) {
						last = value;
					}
					return values.eof() && last == 1;
				}
			}
			return false;
		}
	}

	FirstCheckin::FirstCheckin(StartupImage startup, pid_t pid, uint32_t architecture, Descriptor pidfd,
			Descriptor guestRoot):
		_startup(std::move(startup)), _pid(pid), _architecture(architecture), _pidfd(std::move(pidfd)),
		_guestRoot(std::move(guestRoot)) {}

	bool FirstCheckin::live() const {
		pollfd target{_pidfd.get(), POLLIN, 0};
		return poll(&target, 1, 0) == 0;
	}

	std::unique_ptr<FirstCheckin> FirstCheckin::arm(StartupImage&& startup, pid_t pid, uint32_t architecture,
			int guestRoot, std::string& error) {
		error.clear();
		if (pid <= 1 || !startup._executable || !startup._data || !startup._mountNamespace
				|| startup._launchRequirement.empty() || !startup._uid || !startup._gid || !architecture) {
			error = "invalid container bootstrap handoff";
			return {};
		}
		Descriptor root(fcntl(guestRoot, F_DUPFD_CLOEXEC, 3));
		Descriptor pidfd(static_cast<int>(syscall(SYS_pidfd_open, pid, 0)));
		siginfo_t child = {};
		if (!root || !pidfd || waitid(P_PIDFD, pidfd.get(), &child, WEXITED | WNOHANG | WNOWAIT) != 0
				|| child.si_pid != 0 || !setupMatches(pid, startup._mountNamespace.get(), root.get(), startup._data.get())) {
			error = "container bootstrap must be the live supervisor child in the enrolled view";
			return {};
		}
		return std::unique_ptr<FirstCheckin>(new FirstCheckin(std::move(startup), pid, architecture, std::move(pidfd), std::move(root)));
	}

	bool FirstCheckin::readyFor(pid_t peerPid) const {
		std::lock_guard lock(_mutex);
		return peerPid == _pid && !_boundProcess && live();
	}

	bool FirstCheckin::accepts(pid_t peerPid, uid_t peerUid, gid_t peerGid, bool initialCheckin,
			pid_t guestPid, pid_t guestTid, uint32_t architecture) const {
		std::lock_guard lock(_mutex);
		if (peerPid != _pid || peerUid != _startup._uid || peerGid != _startup._gid || guestPid != 1
				|| architecture != _architecture || !live()) {
			return false;
		}
		return !_startup._executable || (initialCheckin && guestTid == 1
			&& setupMatches(_pid, _startup._mountNamespace.get(), _guestRoot.get(), _startup._data.get()));
	}

	bool FirstCheckin::acceptsProcess(pid_t peerPid, uint64_t processIdentity) const {
		std::lock_guard lock(_mutex);
		return peerPid == _pid && live() && (!_boundProcess || *_boundProcess == processIdentity);
	}

	int FirstCheckin::lookupData(pid_t peerPid, uint64_t processIdentity, std::string_view identifier,
			uid_t& guestUid) const {
		std::lock_guard lock(_mutex);
		if (peerPid != _pid || !_boundProcess || *_boundProcess != processIdentity || !live()) {
			return -EPERM;
		}
		if (identifier != _startup._identifier) {
			return -ENOENT;
		}
		if (!exposesApprovedData(_guestRoot.get(), _startup._data.get())) {
			return -EACCES;
		}
		guestUid = _startup._guestUid;
		return 0;
	}

	bool FirstCheckin::bind(pid_t peerPid, uint64_t processIdentity, const std::function<bool(const StartupImage&)>& install) {
		std::lock_guard lock(_mutex);
		if (peerPid != _pid || !live()) {
			return false;
		}
		if (_boundProcess) {
			return *_boundProcess == processIdentity;
		}
		if (!setupMatches(_pid, _startup._mountNamespace.get(), _guestRoot.get(), _startup._data.get()) || !install(_startup)) {
			return false;
		}
		// Keep the verified Data view and lifetime handle in the server. The
		// process retains its own duplicate of the approved executable only.
		_boundProcess = processIdentity;
		_startup._executable = Descriptor();
		_startup._launchRequirement.clear();
		return true;
	}
}
