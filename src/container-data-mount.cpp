/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/container-data-mount.hpp>

#include <cerrno>
#include <charconv>
#include <dirent.h>
#include <fstream>
#include <fcntl.h>
#include <linux/mount.h>
#include <memory>
#include <sched.h>
#include <string_view>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

namespace DarlingServer::ContainerEnrollment {
	namespace {
		bool hostIdentityMap(const char* path) {
			std::ifstream mapping(path);
			uint64_t inner, outer, length;
			std::string extra;
			return (mapping >> inner >> outer >> length) && inner == 0 && outer == 0
				&& length == UINT32_MAX && !(mapping >> extra) && mapping.eof();
		}

		Descriptor currentMountNamespace() {
			return Descriptor(open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC));
		}

		bool sameNamespace(int saved, int current) {
			struct stat a, b;
			return fstat(saved, &a) == 0 && fstat(current, &b) == 0
				&& a.st_dev == b.st_dev && a.st_ino == b.st_ino;
		}

		bool validIdentity(uid_t uid, gid_t gid) {
			return uid != 0 && uid != 65534 && uid != static_cast<uid_t>(-1)
				&& gid != 0 && gid != 65534 && gid != static_cast<gid_t>(-1);
		}

		bool emptyDirectory(int target) {
			int scan = openat(target, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			if (scan < 0) {
				return false;
			}
			std::unique_ptr<DIR, int(*)(DIR*)> entries(fdopendir(scan), closedir);
			if (!entries) {
				close(scan);
				return false;
			}
			for (;;) {
				errno = 0;
				auto* entry = readdir(entries.get());
				if (!entry) {
					return errno == 0;
				}
				std::string_view name(entry->d_name);
				if (name != "." && name != "..") {
					return false;
				}
			}
		}

		bool ownerPrivate(int fd, uid_t uid, gid_t gid) {
			struct stat st;
			return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)
				&& st.st_uid == uid && st.st_gid == gid && (st.st_mode & 07777) == 0700;
		}

		bool inCurrentMountNamespace(int fd) {
#if defined(SYS_statx) && defined(STATX_MNT_ID)
			struct statx st = {};
			if (syscall(SYS_statx, fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &st) != 0
					|| !(st.stx_mask & STATX_MNT_ID)) {
				return false;
			}
			std::ifstream mounts("/proc/self/mountinfo");
			std::string line;
			while (std::getline(mounts, line)) {
				auto separator = line.find(' ');
				if (separator != std::string::npos) {
					uint64_t mountId = 0;
					const char* end = line.data() + separator;
					auto parsed = std::from_chars(line.data(), end, mountId);
					if (parsed.ec == std::errc() && parsed.ptr == end && mountId == st.stx_mnt_id) {
						return true;
					}
				}
			}
#endif
			return false;
		}

		bool trustedAnchor(int fd) {
			struct stat st;
			return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 0
				&& (st.st_mode & (0022 | S_IXOTH)) == S_IXOTH;
		}
	}

	PrivateMountNamespace::PrivateMountNamespace(Descriptor fd, Descriptor dataTree, uid_t uid, gid_t gid):
		_namespace(std::move(fd)), _dataTree(std::move(dataTree)), _uid(uid), _gid(gid) {}

	std::optional<PrivateMountNamespace> PrivateMountNamespace::enter(const Record& enrollment, std::string& error) {
		error.clear();
		if (getuid() != 0 || geteuid() != 0
				|| !hostIdentityMap("/proc/self/uid_map") || !hostIdentityMap("/proc/self/gid_map")) {
			error = "a private Data view requires a privileged supervisor";
			return {};
		}
		if (!validIdentity(enrollment.uid, enrollment.gid)
				|| !ownerPrivate(enrollment.data.get(), enrollment.uid, enrollment.gid)) {
			error = "Data directory no longer matches its enrolled host identity";
			return {};
		}
#if defined(SYS_open_tree) && defined(SYS_mount_setattr) && defined(SYS_move_mount)
		// Clone before unshare. The enrolled descriptor still names a mount
		// in the original namespace after unshare, where open_tree cannot clone it.
		Descriptor tree(static_cast<int>(syscall(SYS_open_tree, enrollment.data.get(), "",
			OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH)));
		if (!tree) {
			error = "cannot clone the enrolled Data mount";
			return {};
		}
		struct mount_attr attr = {};
		attr.attr_set = MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC;
		attr.propagation = MS_PRIVATE;
		if (syscall(SYS_mount_setattr, tree.get(), "", AT_EMPTY_PATH, &attr, sizeof(attr)) != 0) {
			error = "cannot apply private Data mount attributes";
			return {};
		}
		auto original = currentMountNamespace();
		if (!original || unshare(CLONE_NEWNS) != 0) {
			error = "cannot create a private mount namespace";
			return {};
		}
		auto isolated = currentMountNamespace();
		if (!isolated || sameNamespace(original.get(), isolated.get())
				|| mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
			error = "cannot isolate mount propagation";
			return {};
		}
		return PrivateMountNamespace(std::move(isolated), std::move(tree), enrollment.uid, enrollment.gid);
#else
		error = "the build headers do not support private descriptor mounts";
		return {};
#endif
	}

	bool PrivateMountNamespace::mountData(int anchor, std::string& error) {
		error.clear();
		auto current = currentMountNamespace();
		if (getuid() != 0 || geteuid() != 0 || !current || !sameNamespace(_namespace.get(), current.get())) {
			error = "Data mount requires the supervisor's private mount namespace";
			return false;
		}
		if (!_dataTree || !ownerPrivate(_dataTree.get(), _uid, _gid)) {
			error = "detached Data mount is already used or no longer has its enrolled identity";
			return false;
		}
		if (!trustedAnchor(anchor) || !inCurrentMountNamespace(anchor)) {
			error = "Data mount anchor is not protected inside this namespace";
			return false;
		}
		Descriptor target(openat(anchor, "Data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (!target || !inCurrentMountNamespace(target.get()) || !ownerPrivate(target.get(), 0, 0)
				|| !emptyDirectory(target.get())) {
			error = "Data mount placeholder is not an empty protected directory";
			return false;
		}
#if defined(SYS_move_mount)
		if (syscall(SYS_move_mount, _dataTree.get(), "", target.get(), "",
				MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH) != 0) {
			error = "cannot attach the private Data mount";
			return false;
		}
		_dataTree = Descriptor();
		return true;
#else
		error = "the build headers do not support private descriptor mounts";
		return false;
#endif
	}
}
