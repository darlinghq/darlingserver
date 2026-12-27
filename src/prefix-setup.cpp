/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Lubos Dolezel
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <darlingserver/prefix-setup.hpp>

#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <sys/resource.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <vector>

namespace DarlingServer::PrefixSetup {

namespace {

// A directory listing with its own file offset, so that the descriptor it was opened from can still
// be used for *at() calls.
class DirList {
	DIR* _dir = nullptr;
public:
	explicit DirList(int dirFd) {
		int fd = openat(dirFd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (fd >= 0) {
			_dir = fdopendir(fd);
			if (!_dir) {
				close(fd);
			}
		}
	}
	~DirList() {
		if (_dir) {
			closedir(_dir);
		}
	}
	DirList(const DirList&) = delete;
	DirList& operator=(const DirList&) = delete;

	bool ok() const { return _dir != nullptr; }
	int fd() const { return dirfd(_dir); }

	// The next name other than "." and "..", or nullptr at the end or on error (errno tells them apart).
	const char* next() {
		for (;;) {
			errno = 0;
			struct dirent* ent = readdir(_dir);
			if (!ent) {
				return nullptr;
			}
			if (strcmp(ent->d_name, ".") != 0 && strcmp(ent->d_name, "..") != 0) {
				return ent->d_name;
			}
		}
	}
};

class Fd {
	int _fd;
public:
	explicit Fd(int fd = -1): _fd(fd) {}
	~Fd() {
		if (_fd >= 0) {
			close(_fd);
		}
	}
	Fd(const Fd&) = delete;
	Fd& operator=(const Fd&) = delete;
	int get() const { return _fd; }
	bool ok() const { return _fd >= 0; }
};

std::string join(const std::string& dir, const char* name) {
	return dir.empty() ? std::string(name) : dir + "/" + name;
}

// What the owner of the upper tree can cause by changing it while root works in it: the name is
// gone, now exists, or is not of the kind it was a moment ago.
bool changedMeanwhile(int error) {
	return error == ENOENT || error == EEXIST || error == ELOOP || error == ENOTDIR || error == EISDIR || error == ENOTEMPTY;
}

void skipped(const std::string& path, const char* why) {
	fprintf(stderr, "Skipping %s in the prefix: %s\n", path.c_str(), why);
}

bool failed(const char* what, const std::string& path) {
	fprintf(stderr, "Cannot %s %s: %s\n", what, path.c_str(), strerror(errno));
	return false;
}

int compareTimespec(const struct timespec& a, const struct timespec& b) {
	if (a.tv_sec != b.tv_sec) {
		return (a.tv_sec > b.tv_sec) ? 1 : -1;
	} else if (a.tv_nsec != b.tv_nsec) {
		return (a.tv_nsec > b.tv_nsec) ? 1 : -1;
	}
	return 0;
}

std::string procFdPath(int fd) {
	return "/proc/self/fd/" + std::to_string(fd);
}

void mirrorBelow(int lowerFd, int upperFd, const std::string& path) {
	DirList lower(lowerFd);
	if (!lower.ok()) {
		failed("read", path.empty() ? std::string("the lower directory") : path);
		return;
	}

	while (const char* name = lower.next()) {
		std::string childPath = join(path, name);
		struct stat from;
		if (fstatat(lower.fd(), name, &from, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(from.st_mode)) {
			continue;
		}

		bool created = mkdirat(upperFd, name, 0700) == 0;
		if (!created && (errno == EACCES || errno == EPERM)) {
			// The directory above is in the prefix but not the user's to change: the guest's root
			// made it (or took it over) and keeps it. The new directory then stays what it is
			// in the image, which is how every directory behaved before the mirroring existed, and
			// nothing under it can be created either. This is no failure of the update.
			continue;
		}
		if (!created && errno != EEXIST) {
			failed("create", childPath);
			continue;
		}

		// Whatever is there now, only a real directory is entered.
		Fd upper(openat(upperFd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (!upper.ok()) {
			if (!changedMeanwhile(errno)) {
				failed("open", childPath);
			}
			continue;
		}
		Fd lowerChild(openat(lower.fd(), name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		if (lowerChild.ok()) {
			mirrorBelow(lowerChild.get(), upper.get(), childPath);
		}

		// After the subdirectories, as the lower mode may not let the user create them.
		struct stat now;
		if (created && fstat(upper.get(), &now) == 0 && now.st_uid == geteuid() && fchmod(upper.get(), from.st_mode & ALLPERMS) != 0) {
			failed("set the permissions of", childPath);
		}
	}
	if (errno != 0) {
		failed("read", path);
	}
}

// Only copies created in this traversal may supply a hard link. Pin the copy
// itself, never a pathname in the user's tree or an inode in the installation.
struct CopiedFile {
	Fd fd;
	timespec lowerChange;
	nlink_t names = 1;

	CopiedFile(int out, const struct stat& from):
		fd(fcntl(out, F_DUPFD_CLOEXEC, 0)), lowerChange(from.st_ctim) {}
};
struct CopiedLinks {
	std::map<std::pair<dev_t, ino_t>, CopiedFile> files;
	size_t limit = 64;

	CopiedLinks() {
		// Bound the extra descriptors retained for incomplete link groups.
		struct rlimit descriptors;
		if (getrlimit(RLIMIT_NOFILE, &descriptors) == 0 && descriptors.rlim_cur / 4 < limit) {
			limit = descriptors.rlim_cur / 4;
		}
	}
};

bool copyBelow(int lowerFd, int upperFd, const std::string& path, CopiedLinks* links);

void showBelow(int lowerFd, int upperFd, const std::string& path, const char* opaqueMark) {
	DirList lower(lowerFd);
	if (!lower.ok()) {
		failed("read", path.empty() ? std::string("the lower directory") : path);
		return;
	}

	while (const char* name = lower.next()) {
		const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
		// only where both trees have a real directory
		Fd lowerChild(openat(lower.fd(), name, flags)), upper(openat(upperFd, name, flags));
		if (!lowerChild.ok() || !upper.ok()) {
			continue;
		}
		std::string childPath = join(path, name);
		if (fremovexattr(upper.get(), opaqueMark) != 0 && errno != ENODATA && errno != ENOTSUP && errno != EPERM) {
			failed("show the image's content of", childPath);
		}
		showBelow(lowerChild.get(), upper.get(), childPath, opaqueMark);
	}
}

// Whether the copy gives files the owners of the lower ones. Only root can; the copy is made by one
// thread, and this is set once before it starts. Without it the files belong to whoever copies, and
// the set-ID bits, which would then name that user rather than the lower owner, are not kept.
bool keepOwners = true;

// Set for the fill mode: only what the upper tree lacks is created, and nothing existing is replaced.
bool onlyMissing = false;

// A copy made without root (keepOwners is false) can only contain what its user can read; the system
// image has a few root-only files (a print backend, for one) that such a user could not use anyway.
bool unreadableByCopier(int error) {
	return !keepOwners && error == EACCES;
}

mode_t copiedMode(mode_t lowerMode) {
	mode_t mode = lowerMode & ALLPERMS;
	return keepOwners ? mode : (mode & ~(S_ISUID | S_ISGID));
}

// Owner and times of a symbolic link, through a descriptor of the link itself.
bool setLinkAttributes(int upperFd, const char* name, const struct stat& from, const std::string& path) {
	Fd link(openat(upperFd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC));
	struct stat st;
	if (!link.ok() || fstat(link.get(), &st) != 0) {
		if (!link.ok() && changedMeanwhile(errno)) {
			skipped(path, "it changed while being updated");
			return true;
		}
		return failed("open", path);
	}
	if (!S_ISLNK(st.st_mode)) {
		skipped(path, "it changed while being updated");
		return true;
	}
	if (keepOwners && fchownat(link.get(), "", from.st_uid, from.st_gid, AT_EMPTY_PATH) != 0) {
		return failed("set the owner of", path);
	}
	const struct timespec times[] = { from.st_atim, from.st_mtim };
	// Kernels that do not take AT_EMPTY_PATH here refuse it with EINVAL; the times of a link are
	// then left alone rather than set by name.
	if (utimensat(link.get(), "", times, AT_EMPTY_PATH) != 0 && errno != EINVAL) {
		return failed("set the times of", path);
	}
	return true;
}

// The attributes of an existing regular file whose modification time matches the lower file's.
// Its contents are not known to be the lower file's, so it never gets a set-ID bit, and a file with
// other links is left alone, as changing it would change files elsewhere.
bool updateFileAttributes(int upperFd, const char* name, const struct stat& from, const struct stat& to, const std::string& path) {
	mode_t mode = from.st_mode & ALLPERMS & ~(S_ISUID | S_ISGID);
	if (keepOwners && to.st_uid == from.st_uid && to.st_gid == from.st_gid && (to.st_mode & ALLPERMS) == (from.st_mode & ALLPERMS)) {
		return true;
	}
	if (!keepOwners && (to.st_mode & ALLPERMS) == mode) {
		return true;
	}

	Fd file(openat(upperFd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC));
	struct stat st;
	if (!file.ok() || fstat(file.get(), &st) != 0) {
		if (!file.ok() && changedMeanwhile(errno)) {
			skipped(path, "it changed while being updated");
			return true;
		}
		return failed("open", path);
	}
	if (!S_ISREG(st.st_mode)) {
		skipped(path, "it changed while being updated");
		return true;
	}
	if (st.st_nlink != 1) {
		skipped(path, "it has other hard links");
		return true;
	}

	// An O_PATH descriptor takes neither fchmod() nor futimens(); its /proc/self/fd entry leads to
	// this very file.
	std::string self = procFdPath(file.get());
	const struct timespec times[] = { from.st_atim, from.st_mtim };
	if (keepOwners && fchownat(file.get(), "", from.st_uid, from.st_gid, AT_EMPTY_PATH) != 0) {
		return failed("set the owner of", path);
	}
	if (chmod(self.c_str(), mode) != 0) {
		return failed("set the permissions of", path);
	}
	if (utimensat(AT_FDCWD, self.c_str(), times, 0) != 0) {
		return failed("set the times of", path);
	}
	return true;
}

bool copyFile(int lowerFd, int upperFd, const char* name, const struct stat& from, const std::string& path, CopiedLinks* links) {
	Fd in(openat(lowerFd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
	if (!in.ok()) {
		if (unreadableByCopier(errno)) {
			skipped(path, "this user cannot read it");
			return true;
		}
		return failed("read", path);
	}
	const auto key = std::make_pair(from.st_dev, from.st_ino);
	if (links && from.st_nlink > 1) {
		struct stat source;
		if (fstat(in.get(), &source) != 0) {
			return failed("inspect", path);
		}
		auto it = links->files.find(key);
		if (!S_ISREG(source.st_mode) || source.st_dev != from.st_dev || source.st_ino != from.st_ino ||
			compareTimespec(source.st_ctim, from.st_ctim) != 0 ||
			(it != links->files.end() && compareTimespec(it->second.lowerChange, from.st_ctim) != 0)) {
			errno = ESTALE;
			return failed("copy changed lower file", path);
		}
		if (it != links->files.end()) {
			auto& copy = it->second;
			struct stat current;
			if (fstat(copy.fd.get(), &current) != 0) {
				return failed("inspect copy of", path);
			}
			if (current.st_nlink != copy.names || current.st_size != from.st_size ||
				(current.st_mode & ALLPERMS) != copiedMode(from.st_mode) ||
				compareTimespec(current.st_mtim, from.st_mtim) != 0) {
				errno = ESTALE;
				return failed("link changed copy of", path);
			}
			// Follow only our own descriptor. linkat never replaces the destination.
			if (linkat(AT_FDCWD, procFdPath(copy.fd.get()).c_str(), upperFd, name, AT_SYMLINK_FOLLOW) != 0) {
				if (errno == EEXIST) {
					skipped(path, "it changed while being copied");
					return true;
				}
				// A prefix may span filesystems, or the destination may not support links.
				// Preserve the existing ability to copy the contents independently there.
				if (errno != EXDEV && errno != EOPNOTSUPP && errno != EPERM && errno != EACCES && errno != EMLINK) {
					return failed("link", path);
				}
			} else {
				if (++copy.names == from.st_nlink) {
					links->files.erase(it);
				}
				return true;
			}
		}
	}
	// A partial file at the final name looks like a newer user file on retry.
	// Publish ordinary prefix copies only after their contents and metadata are ready.
	int staged = -1;
#ifndef __ANDROID__
	if (!keepOwners) {
		staged = openat(upperFd, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
		if (staged < 0 && errno != EOPNOTSUPP) {
			return failed("stage", path);
		}
	}
#endif
	// Keep exclusive creation on filesystems without unnamed temporary files.
	Fd out(staged >= 0 ? staged :
		openat(upperFd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
	if (!out.ok()) {
		if (changedMeanwhile(errno)) {
			skipped(path, "it changed while being copied");
			return true;
		}
		return failed("create", path);
	}

	std::vector<char> buffer(1 << 16);
	for (;;) {
		ssize_t got = read(in.get(), buffer.data(), buffer.size());
		if (got < 0 && errno == EINTR) {
			continue;
		}
		if (got <= 0) {
			if (got < 0) {
				failed("read", path);
				if (staged < 0) unlinkat(upperFd, name, 0);
				return false;
			}
			break;
		}
		for (ssize_t done = 0; done < got; ) {
			ssize_t put = write(out.get(), buffer.data() + done, got - done);
			if (put < 0 && errno == EINTR) {
				continue;
			}
			if (put <= 0) {
				failed("write", path);
				if (staged < 0) unlinkat(upperFd, name, 0);
				return false;
			}
			done += put;
		}
	}

	// The owner first: changing it clears set-ID bits, which the mode then sets.
	const struct timespec times[] = { from.st_atim, from.st_mtim };
	if (keepOwners && fchown(out.get(), from.st_uid, from.st_gid) != 0) {
		return failed("set the owner of", path);
	}
	if (fchmod(out.get(), copiedMode(from.st_mode)) != 0) {
		return failed("set the permissions of", path);
	}
	if (futimens(out.get(), times) != 0) {
		return failed("set the times of", path);
	}
	// Follow only our held descriptor; linkat never replaces an existing name.
	if (staged >= 0 && linkat(AT_FDCWD, procFdPath(out.get()).c_str(), upperFd, name, AT_SYMLINK_FOLLOW) != 0) {
		if (errno == EEXIST) {
			skipped(path, "it changed while being copied");
			return true;
		}
		return failed("publish", path);
	}
	if (links && from.st_nlink > 1 && links->files.size() < links->limit) {
		auto copy = links->files.try_emplace(key, out.get(), from);
		if (!copy.first->second.fd.ok()) {
			int error = errno;
			links->files.erase(copy.first);
			if (error != EMFILE && error != ENFILE) {
				errno = error;
				return failed("retain copy of", path);
			}
			// The file is complete; release optional tracking rather than fail the copy.
			links->files.clear();
		}
	}
	return true;
}

bool copySymlink(int lowerFd, int upperFd, const char* name, const struct stat& from, const std::string& path) {
	std::vector<char> target(from.st_size > 0 ? from.st_size + 1 : 4096);
	ssize_t len = readlinkat(lowerFd, name, target.data(), target.size());
	if (len < 0 || (size_t)len >= target.size()) {
		return failed("read the link", path);
	}
	target[len] = '\0';

	if (symlinkat(target.data(), upperFd, name) != 0) {
		if (changedMeanwhile(errno)) {
			skipped(path, "it changed while being copied");
			return true;
		}
		return failed("create", path);
	}
	return setLinkAttributes(upperFd, name, from, path);
}

bool copyDirectory(int lowerFd, int upperFd, const char* name, const struct stat& from, bool exists, const std::string& path, CopiedLinks* links) {
	Fd lower(openat(lowerFd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (!lower.ok()) {
		if (!unreadableByCopier(errno)) {
			return failed("read", path);
		}
		skipped(path, "this user cannot read it");
		// The first copy creates an empty directory with the lower mode.
		// A later launch need not open that directory to skip the same subtree.
		if (exists) {
			return true;
		}
	}

	bool created = false;
	if (!exists) {
		if (mkdirat(upperFd, name, 0700) == 0) {
			created = true;
		} else if (errno != EEXIST) {
			return failed("create", path);
		}
	}

	Fd upper(openat(upperFd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
	if (!upper.ok()) {
		if (changedMeanwhile(errno)) {
			skipped(path, "it is not a directory");
			return true;
		}
		return failed("open", path);
	}

	if (created) {
		// Only the directory made here gets the lower attributes, not one put in its place.
		struct stat now;
		if (fstat(upper.get(), &now) != 0) {
			return failed("open", path);
		}
		created = now.st_uid == geteuid();
		if (created && keepOwners && (fchown(upper.get(), from.st_uid, from.st_gid) != 0 ||
				fchmod(upper.get(), copiedMode(from.st_mode)) != 0)) {
			return failed("set the owner and permissions of", path);
		}
	}

	bool copied = !lower.ok() || copyBelow(lower.get(), upper.get(), path, links);

	// An ordinary copier needs the private mkdir mode until all children
	// are in place. Never change permissions on an existing prefix directory.
	if (created && !keepOwners && fchmod(upper.get(), copiedMode(from.st_mode)) != 0) {
		return failed("set the permissions of", path);
	}
	if (!copied || !lower.ok()) {
		return copied;
	}

	// The times last, as filling the directory changed them.
	const struct timespec times[] = { from.st_atim, from.st_mtim };
	if (created && futimens(upper.get(), times) != 0) {
		return failed("set the times of", path);
	}
	return true;
}

// Older installs gave a directory of the prefix (usr/share/zoneinfo) as a link to the host's copy of
// the same path through the mirror directory (../../system-root/<path>). Only such a link is theirs;
// a link anywhere else, or to another path, was made by the user.
bool isOlderInstallLink(int upperFd, const char* name, const std::string& path) {
	char buf[PATH_MAX];
	ssize_t len = readlinkat(upperFd, name, buf, sizeof(buf) - 1);
	if (len <= 0) {
		return false;
	}
	std::string target(buf, len);
	size_t up = 0;
	while (target.compare(up, 3, "../") == 0) {
		up += 3;
	}
	return up > 0 && target == target.substr(0, up) + "system-root/" + path;
}

// Some paths of the image are aliases: the install makes them links to another path of the image
// (darling_iossupport_alias and darling_iossupport_swift_alias). A later Darling can have a directory
// or a file of its own there, which the link in a copied prefix would hide for good. A link is taken
// for ours only at a path where the install makes one and with exactly the target it writes there.
// A user's link like that cannot be told apart, and leads to Darling's own framework anyway.
bool isOwnAlias(int upperFd, const char* name, const std::string& path) {
	static const struct { const char* dir; const char* target; } aliases[] = {
		{ "System/iOSSupport/System/Library/Frameworks/", "../../../../Library/Frameworks/" },
		{ "System/iOSSupport/System/Library/PrivateFrameworks/", "../../../../Library/PrivateFrameworks/" },
		{ "System/iOSSupport/usr/lib/swift/", "../../../../../usr/lib/swift/" },
	};

	for (const auto& alias: aliases) {
		if (path.compare(0, strlen(alias.dir), alias.dir) != 0 || path.compare(strlen(alias.dir), std::string::npos, name) != 0) {
			continue;
		}
		char buf[PATH_MAX];
		ssize_t len = readlinkat(upperFd, name, buf, sizeof(buf));
		return len > 0 && std::string(buf, len) == std::string(alias.target) + name;
	}
	return false;
}

bool copyEntry(int lowerFd, int upperFd, const char* name, const std::string& path, CopiedLinks* links) {
	struct stat from, to;
	if (fstatat(lowerFd, name, &from, AT_SYMLINK_NOFOLLOW) != 0) {
		return failed("read", path);
	}
	bool exists = fstatat(upperFd, name, &to, AT_SYMLINK_NOFOLLOW) == 0;
	if (!exists && errno != ENOENT) {
		return failed("look at", path);
	}

	// A link an older install left where the lower tree now has a directory, and an alias of the
	// install where it now has a directory or a file, give way to it. Any other link is the user's
	// and stays. A start that ends here leaves nothing, which the next one copies.
	if (!onlyMissing && exists && S_ISLNK(to.st_mode) &&
			((S_ISDIR(from.st_mode) && isOlderInstallLink(upperFd, name, path)) ||
			((S_ISDIR(from.st_mode) || S_ISREG(from.st_mode)) && isOwnAlias(upperFd, name, path)))) {
		if (unlinkat(upperFd, name, 0) != 0) {
			if (changedMeanwhile(errno)) {
				skipped(path, "it changed while being replaced");
				return true;
			}
			return failed("remove the old link", path);
		}
		exists = false;
	}

	if (S_ISDIR(from.st_mode)) {
		if (exists && !S_ISDIR(to.st_mode)) {
			return true;
		}
		return copyDirectory(lowerFd, upperFd, name, from, exists, path, links);
	}

	if (onlyMissing && exists) {
		return true;
	}

	if (!S_ISREG(from.st_mode) && !S_ISLNK(from.st_mode)) {
		skipped(path, "only directories, files and symbolic links are copied");
		return true;
	}

	if (exists) {
		if ((from.st_mode & S_IFMT) != (to.st_mode & S_IFMT)) {
			return true;
		}
		int newer = compareTimespec(from.st_mtim, to.st_mtim);
		if (newer < 0) {
			// the prefix has a newer one; keep it
			return true;
		} else if (newer == 0) {
			// presumably the same; refresh the attributes in case they changed
			return S_ISREG(from.st_mode) ? updateFileAttributes(upperFd, name, from, to, path) : setLinkAttributes(upperFd, name, from, path);
		}
		if (unlinkat(upperFd, name, 0) != 0) {
			if (changedMeanwhile(errno)) {
				skipped(path, "it changed while being replaced");
				return true;
			}
			return failed("remove the old", path);
		}
	}

	return S_ISREG(from.st_mode) ? copyFile(lowerFd, upperFd, name, from, path, links) : copySymlink(lowerFd, upperFd, name, from, path);
}

bool copyBelow(int lowerFd, int upperFd, const std::string& path, CopiedLinks* links) {
	DirList lower(lowerFd);
	if (!lower.ok()) {
		return failed("read", path.empty() ? std::string("the lower directory") : path);
	}
	while (const char* name = lower.next()) {
		if (!copyEntry(lower.fd(), upperFd, name, join(path, name), links)) {
			return false;
		}
	}
	if (errno != 0) {
		return failed("read", path);
	}
	return true;
}

}

bool isPlainOptionPath(std::string_view path) {
	if (path.empty() || path[0] != '/') {
		return false;
	}
	for (unsigned char c: path) {
		if (c < 0x20 || c == 0x7f || c == ',' || c == ':' || c == '\\') {
			return false;
		}
	}
	return true;
}

bool splitPath(std::string_view path, std::string& parent, std::string& name) {
	if (path.empty() || path[0] != '/') {
		return false;
	}
	size_t end = path.find_last_not_of('/');
	if (end == std::string_view::npos) {
		return false;
	}
	std::string_view trimmed = path.substr(0, end + 1);
	size_t slash = trimmed.rfind('/');
	std::string_view last = trimmed.substr(slash + 1);
	if (last == "." || last == "..") {
		return false;
	}
	std::string_view dir = trimmed.substr(0, slash);
	size_t dirEnd = dir.find_last_not_of('/');
	parent = (dirEnd == std::string_view::npos) ? std::string("/") : std::string(dir.substr(0, dirEnd + 1));
	name = std::string(last);
	return true;
}

bool prefixDirAcceptable(const struct stat& st, uid_t uid, gid_t gid) {
	if (!S_ISDIR(st.st_mode) || st.st_uid != uid) {
		return false;
	}
	if (st.st_mode & S_IWOTH) {
		return false;
	}
	return !(st.st_mode & S_IWGRP) || st.st_gid == gid;
}

bool workDirAcceptable(const struct stat& st, uid_t uid) {
	if (!S_ISDIR(st.st_mode)) {
		return false;
	}
	if (st.st_uid == uid) {
		return true;
	}
	return st.st_uid == 0 && !(st.st_mode & (S_IWGRP | S_IWOTH));
}

bool privateRootDirAcceptable(const struct stat& st) {
	return S_ISDIR(st.st_mode) && st.st_uid == 0 && !(st.st_mode & (S_IRWXG | S_IRWXO));
}

void mirrorDirectories(int lowerFd, int upperFd) {
	mirrorBelow(lowerFd, upperFd, "");
}

void showImageDirectories(int lowerFd, int upperFd, const char* opaqueMark) {
	showBelow(lowerFd, upperFd, "", opaqueMark);
}

void mirrorEditedFiles(int lowerFd, int upperFd) {
	const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
	Fd lowerPrivate(openat(lowerFd, "private", flags)), upperPrivate(openat(upperFd, "private", flags));
	Fd lower(openat(lowerPrivate.get(), "etc", flags)), upper(openat(upperPrivate.get(), "etc", flags));
	struct stat st;
	if (!lower.ok() || !upper.ok() || fstat(upper.get(), &st) != 0 || st.st_uid != geteuid()) {
		return;
	}

	keepOwners = false;
	onlyMissing = true;
	for (const char* name: { "hosts", "shells" }) {
		if (fstatat(lower.get(), name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
			copyEntry(lower.get(), upper.get(), name, std::string("private/etc/") + name, nullptr);
		}
	}
	onlyMissing = false;
	keepOwners = true;
}

bool copyTree(int lowerFd, int upperFd, bool giveLowerOwners) {
	keepOwners = giveLowerOwners;
	CopiedLinks links;
	return copyBelow(lowerFd, upperFd, "", giveLowerOwners ? nullptr : &links);
}

bool fillTree(int lowerFd, int upperFd) {
	keepOwners = false;
	onlyMissing = true;
	bool ok = copyBelow(lowerFd, upperFd, "", nullptr);
	onlyMissing = false;
	keepOwners = true;
	return ok;
}

bool findUserDir(std::string_view contents, std::string_view name, std::string_view home, std::string& dir) {
	std::string key = "XDG_" + std::string(name) + "_DIR=";
	bool found = false;

	while (!contents.empty()) {
		size_t eol = contents.find('\n');
		std::string_view line = contents.substr(0, eol);
		contents = (eol == std::string_view::npos) ? std::string_view() : contents.substr(eol + 1);

		size_t start = line.find_first_not_of(" \t");
		if (start == std::string_view::npos || line[start] == '#') {
			continue;
		}
		line = line.substr(start);
		if (line.substr(0, key.size()) != key) {
			continue;
		}
		line = line.substr(key.size());

		// a double-quoted value, then nothing but blanks
		if (line.empty() || line[0] != '"') {
			continue;
		}
		std::string value;
		size_t i = 1;
		bool closed = false;
		for (; i < line.size(); i++) {
			char c = line[i];
			if (c == '"') {
				closed = true;
				break;
			}
			if (c == '\\' && i + 1 < line.size()) {
				char next = line[i + 1];
				if (next == '"' || next == '\\' || next == '$' || next == '`') {
					value.push_back(next);
					i++;
					continue;
				}
			}
			value.push_back(c);
		}
		if (!closed || line.find_first_not_of(" \t\r", i + 1) != std::string_view::npos) {
			continue;
		}

		static const std::string_view homeVar = "$HOME";
		std::string_view v = value;
		if (v.substr(0, homeVar.size()) == homeVar && (v.size() == homeVar.size() || v[homeVar.size()] == '/')) {
			dir = std::string(home) + std::string(v.substr(homeVar.size()));
		} else if (!v.empty() && v[0] == '/') {
			dir = value;
		} else {
			continue;
		}
		found = true;
	}

	return found;
}

std::string userDirOrDefault(std::string_view contents, std::string_view name, std::string_view home) {
	std::string dir;
	if (findUserDir(contents, name, home, dir)) {
		return dir;
	}
	dir = std::string(home);
	if (name == "DESKTOP") {
		dir += "/Desktop";
	}
	return dir;
}

};
