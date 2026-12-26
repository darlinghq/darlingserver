// Copyright (C) 2026 Lubos Dolezel
//
// Runs overlayIsUsable() of src/darlingserver.cpp, cut out by tests/host/extract-static.sh into the
// file named by OVERLAY_USABLE_INC, with errors injected into the calls it makes, and on real
// overlays mounted in a new user namespace (skipped where that is not allowed).
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <string>
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

static int statvfsError, openError;
static unsigned long extraMountFlags;

static int injectedFstatvfs(int fd, struct statvfs* st) {
	if (statvfsError) {
		errno = statvfsError;
		return -1;
	}
	int result = fstatvfs(fd, st);
	st->f_flag |= extraMountFlags;
	return result;
}

static int injectedOpenat(int fd, const char* name, int flags) {
	if (openError) {
		errno = openError;
		return -1;
	}
	return openat(fd, name, flags);
}

#define fstatvfs(fd, st) injectedFstatvfs(fd, st)
#define openat(...) injectedOpenat(__VA_ARGS__)
#include OVERLAY_USABLE_INC
#undef openat
#undef fstatvfs

namespace fs = std::filesystem;

static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static bool usable(const std::string& path) {
	int fd = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return false;
	bool result = overlayIsUsable(fd);
	close(fd);
	return result;
}

static int nextDescriptor() {
	int fd = dup(0);
	close(fd);
	return fd;
}

static bool writeFile(const char* path, const std::string& text) {
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	bool ok = fd >= 0 && write(fd, text.data(), text.size()) == (ssize_t)text.size();
	if (fd >= 0)
		close(fd);
	return ok;
}

// A new user and mount namespace, with the caller as its root: what a rootless container has.
static bool enterNamespace() {
	uid_t uid = getuid();
	gid_t gid = getgid();
	return unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0 && writeFile("/proc/self/setgroups", "deny")
		&& writeFile("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1")
		&& writeFile("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1")
		&& mount(nullptr, "/", nullptr, MS_REC | MS_SLAVE, nullptr) == 0;
}

// Mounts an overlay of dir's lower, upper and work directories. With a work directory that the
// kernel cannot empty (a tree three levels deep in it), it mounts read-only.
static int overlayCase(const std::string& dir, bool brokenWorkDir) {
	for (const char* sub: { "/lower/proc", "/upper/proc", "/work", "/merged" })
		fs::create_directories(dir + sub);
	if (brokenWorkDir)
		fs::create_directories(dir + "/work/work/a/b/c");

	pid_t pid = fork();
	if (pid == 0) {
		std::string options = "lowerdir=" + dir + "/lower,upperdir=" + dir + "/upper,workdir=" + dir + "/work,index=off";
		if (!enterNamespace() || mount("overlay", (dir + "/merged").c_str(), "overlay", 0, options.c_str()) != 0)
			_exit(2);
		int merged = open((dir + "/merged").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		int proc = openat(merged, "proc", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		std::printf("opening proc through the overlay: %s\n", proc < 0 ? strerror(errno) : "ok");
		bool result = overlayIsUsable(merged);
		std::fflush(stdout);
		_exit(result ? 0 : 1);
	}
	int status = 0;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

// overlayfs leaves directories without permissions behind
static void allowRemoval(const std::string& path) {
	chmod((path + "/work/work").c_str(), 0700);
}

int main(int argc, char** argv) {
	if (argc != 2)
		return 2;
	setvbuf(stdout, nullptr, _IONBF, 0);
	const std::string root = argv[1];
	fs::create_directories(root + "/plain/proc");
	fs::create_directories(root + "/empty");
	fs::create_directories(root + "/link");
	fs::create_directory_symlink(root + "/plain/proc", root + "/link/proc");

	int plain = open((root + "/plain").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	// the directory stays open, so that a descriptor the check leaves open takes the next number
	int next = nextDescriptor();
	CHECK(overlayIsUsable(plain), "a writable tree with a proc directory is usable");
	CHECK(nextDescriptor() == next, "no descriptor is left open");
	close(plain);
	CHECK(!usable(root + "/empty"), "no proc directory: not usable");
	CHECK(!usable(root + "/link"), "proc is a symbolic link: not usable");
	statvfsError = EIO;
	CHECK(!usable(root + "/plain"), "the mount cannot be checked: not usable");
	statvfsError = 0;
	extraMountFlags = ST_RDONLY;
	CHECK(!usable(root + "/plain"), "mounted read-only: not usable");
	extraMountFlags = 0;
	openError = EPERM;
	CHECK(!usable(root + "/plain"), "proc cannot be opened: not usable");
	openError = 0;

	int good = overlayCase(root + "/good", false);
	if (good == 2) {
		std::printf("SKIP real overlays: this process cannot mount one in a new user namespace\n");
	} else {
		CHECK(good == 0, "a real overlay with a new work directory is usable");
		CHECK(overlayCase(root + "/broken", true) == 1, "a real overlay whose work directory cannot be emptied is not usable");
	}
	allowRemoval(root + "/good");
	allowRemoval(root + "/broken");

	return fails ? 1 : 0;
}
