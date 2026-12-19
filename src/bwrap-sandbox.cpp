/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling Developers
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

#include <darlingserver/bwrap-sandbox.hpp>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

namespace DarlingServer::BwrapSandbox {

const char* const MarkerName = "DARLING_BWRAP_SANDBOX";

// The settings follow the launcher's rule for DARLING_ROOTLESS and DARLING_NONROOT: a value starting
// with '1', 't' or 'T' enables the mode, and anything else, including an empty value, does not.
static bool enabled(const char* value) {
	return value != nullptr && (value[0] == '1' || value[0] == 't' || value[0] == 'T');
}

bool requested(const char* bwrapSetting, bool rootlessInEffect) {
	return rootlessInEffect && enabled(bwrapSetting);
}

bool markerSet() {
	return getenv(MarkerName) != nullptr;
}

std::string workDirectoryPath(const std::string& prefix) {
	// The same directory the kernel's overlayfs uses as its work directory: `<prefix>.workdir/private`,
	// named after the prefix with any trailing slashes removed (see openOverlayWorkDir()).
	std::string trimmed = prefix;

	while (trimmed.size() > 1 && trimmed.back() == '/') {
		trimmed.pop_back();
	}

	return trimmed + ".workdir/private";
}

std::string findBubblewrap(const char* path) {
	if (path == nullptr) {
		return {};
	}

	std::string list(path);
	size_t start = 0;

	while (start <= list.size()) {
		size_t end = list.find(':', start);
		std::string directory = list.substr(start, end == std::string::npos ? std::string::npos : end - start);
		struct stat directorySt, fileSt;

		start = (end == std::string::npos) ? list.size() + 1 : end + 1;

		// An empty component names the working directory and a relative one is the user's, so neither
		// is a place to look for a program this server runs.
		if (directory.empty() || directory[0] != '/') {
			continue;
		}

		// Only the directory's owner may write it: that is what says the program could not have been
		// put there by anyone else.
		if (stat(directory.c_str(), &directorySt) != 0 || !S_ISDIR(directorySt.st_mode) ||
			(directorySt.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
			continue;
		}

		std::string candidate = directory + "/bwrap";

		if (lstat(candidate.c_str(), &fileSt) != 0 || !S_ISREG(fileSt.st_mode)) {
			continue;
		}
		if ((fileSt.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
			continue;
		}
		// The file must not be this user's own. The rootless mode is the only one that enters the
		// sandbox, and there this process *is* the user: uid 0 of the namespace the launcher made. A
		// host file owned by root appears there as an id that is not mapped (65534, "nobody"), so a
		// file whose owner is the id we run as is one the user put there themselves - which is exactly
		// the program that must not be run. (The same test as root would refuse root's own program;
		// the sandbox is never entered as root.)
		if (fileSt.st_uid == geteuid()) {
			continue;
		}
		if (access(candidate.c_str(), X_OK) != 0) {
			continue;
		}

		return candidate;
	}

	return {};
}

std::vector<std::string> commandLine(const std::string& bubblewrap, const std::string& prefix,
	const std::string& workdir, const std::string& image, int argc, char** argv) {
	std::vector<std::string> command;

	command.push_back(bubblewrap);

	// A user namespace of its own, in which this server is root: bubblewrap writes the map "0 0 1"
	// for it, which is the fact RunMode::detect() recognizes as a sandbox's, and root is what makes
	// the mounts below possible without any privilege on the host.
	command.push_back("--unshare-user");
	command.push_back("--uid");
	command.push_back("0");
	command.push_back("--gid");
	command.push_back("0");

	// The one capability this server needs for the mounts bubblewrap leaves to it: the private
	// /dev/shm, the guest's procfs and launchd's own PID namespace.
	command.push_back("--cap-add");
	command.push_back("CAP_SYS_ADMIN");

	// The host's file system, the way the container sees it today: writable, with the host's /dev.
	command.push_back("--bind");
	command.push_back("/");
	command.push_back("/");

	// The host's /dev again, on its own. `--bind` mounts with MS_NODEV, so the devices the bind above
	// brings along cannot be opened (writing to /dev/null fails with EACCES); `--dev-bind` is the one
	// that allows device access, and the container has the host's devices today.
	command.push_back("--dev-bind");
	command.push_back("/dev");
	command.push_back("/dev");

	// The prefix, assembled here rather than by this server: the read-only image below, the prefix
	// above. The paths are single arguments, so nothing in them needs escaping.
	command.push_back("--overlay-src");
	command.push_back(image);
	command.push_back("--overlay");
	command.push_back(prefix);
	command.push_back(workdir);
	command.push_back(prefix);

	// No --unshare-pid and no --proc: this server reads /proc/<pid> with the pids it knows, and
	// RunMode::detect() reads /proc/<parent>/ns/user, so /proc has to stay the one it has today. The
	// guest's own procfs and PID namespace are still made by this server, inside launchd's process.
	//
	// No --die-with-parent either: the container outlives the launcher that started it, as it does
	// without a sandbox.

	command.push_back("--");

	// This server, with its arguments unchanged: the child is the same program with the same prefix,
	// user and readiness pipe.
	for (int i = 0; i < argc; ++i) {
		command.push_back(argv[i]);
	}

	return command;
}

bool ensureWorkDirectory(const std::string& prefix) {
	std::string work = workDirectoryPath(prefix);
	std::string outer = work.substr(0, work.size() - std::strlen("/private"));
	struct stat st;

	// The directory next to the prefix holds the overlay's work directory. The launcher makes it
	// before it starts this server; a prefix from an older launcher, or one the launcher could not
	// finish, gets it here.
	if (mkdir(outer.c_str(), 0700) != 0 && errno != EEXIST) {
		fprintf(stderr, "Cannot create the work directory %s: %s\n", outer.c_str(), strerror(errno));
		return false;
	}
	if (stat(outer.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
		fprintf(stderr, "The work directory %s must be a directory that you own\n", outer.c_str());
		return false;
	}

	// What bubblewrap hands the kernel as the overlay's work directory: empty, and closed to group
	// and others, like the one this server would make for itself.
	if (mkdir(work.c_str(), 0700) != 0 && errno != EEXIST) {
		fprintf(stderr, "Cannot create the work directory %s: %s\n", work.c_str(), strerror(errno));
		return false;
	}
	if (stat(work.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
		(st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
		fprintf(stderr, "The work directory %s must be a directory that only you can use\n", work.c_str());
		return false;
	}

	return true;
}

bool enter(const std::string& bubblewrap, const std::string& prefix, const std::string& workdir,
	const std::string& image, int argc, char** argv) {
	std::vector<std::string> command = commandLine(bubblewrap, prefix, workdir, image, argc, argv);
	std::vector<char*> arguments;
	int error;

	arguments.reserve(command.size() + 1);
	for (std::string& part: command) {
		arguments.push_back(part.data());
	}
	arguments.push_back(nullptr);

	setenv(MarkerName, "1", 1);
	execv(bubblewrap.c_str(), arguments.data());

	// Nothing was replaced, so bubblewrap could not be run at all (removed between finding it and
	// here, or not executable after all). The caller carries on without the sandbox, and the marker
	// must not stay in this process's own environment for it to find.
	error = errno;
	unsetenv(MarkerName);
	fprintf(stderr, "Cannot run %s: %s\nStarting the container without the bubblewrap sandbox.\n",
		bubblewrap.c_str(), strerror(error));
	return false;
}

}
