// Copyright (C) 2026 Lubos Dolezel
//
// Runs overlayIsUsable(), mountOverlayfs() and showImageDirectoriesInPrefix() of src/darlingserver.cpp, cut out by
// tests/host/extract-static.sh into the file named by OVERLAY_USABLE_INC, with errors injected into the
// calls they make, and on real overlays mounted in a new user namespace (skipped where that is not allowed).
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <darlingserver/prefix-setup.hpp>
#include <darlingserver/run-mode.hpp>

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

// errnos for the successive mount() calls, 0 for success; with realMounts the calls go to the kernel
static bool realMounts;
static std::vector<int> mountErrors;
static std::vector<std::string> mountOptions;

static int injectedMount(const char* source, const char* target, const char* type, unsigned long flags, const void* data) {
	if (realMounts)
		return mount(source, target, type, flags, data);
	size_t call = mountOptions.size();
	mountOptions.push_back(static_cast<const char*>(data));
	if (call < mountErrors.size() && mountErrors[call]) {
		errno = mountErrors[call];
		return -1;
	}
	return 0;
}

// what mountOverlayfs() uses of the rest of darlingserver
static DarlingServer::RunMode::Mode runMode;
static std::string setupPath;
#define setupDir setupPath.c_str()
namespace DarlingServer::Config {
	static std::string libexecPath() { return realMounts ? setupPath + "/../lower" : "/lower"; }
}
static std::string procFdPath(int fd) { return "/proc/self/fd/" + std::to_string(fd); }
static bool makeSetupDir(const std::string& path) { return !realMounts || std::filesystem::create_directories(path) || std::filesystem::is_directory(path); }
static bool optionPathsArePlain(std::initializer_list<std::string>) { return true; }
static int moveOntoPrefix(const std::string& merged, int) { return open(realMounts ? merged.c_str() : "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC); }

#define fstatvfs(fd, st) injectedFstatvfs(fd, st)
#define openat(...) injectedOpenat(__VA_ARGS__)
#define mount(...) injectedMount(__VA_ARGS__)
#include OVERLAY_USABLE_INC
#undef mount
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

// Runs mountOverlayfs() with the given mount() errors; checks the options tried, the result and stderr.
static void optionsCase(const std::string& dir, DarlingServer::RunMode::Mode mode, const std::vector<int>& errors,
	const std::vector<std::string>& extras, bool mounted, const std::string& message, const char* what)
{
	runMode = mode;
	setupPath = dir + "/setup";
	mountErrors = errors;
	mountOptions.clear();

	std::string log = dir + "/stderr";
	int saved = dup(2);
	int out = open(log.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	dup2(out, 2);
	int result = mountOverlayfs(100, 101);
	std::fflush(stderr);
	dup2(saved, 2);
	close(saved);
	char text[1024] = {0};
	ssize_t length = pread(out, text, sizeof(text) - 1, 0);
	close(out);
	if (result >= 0)
		close(result);

	std::vector<std::string> expected;
	for (const auto& extra: extras)
		expected.push_back("lowerdir=/lower,upperdir=/proc/self/fd/100,workdir=/proc/self/fd/101" + extra);
	CHECK(length >= 0 && mountOptions == expected && (result >= 0) == mounted && message == text, what);
}

static void optionCases(const std::string& dir) {
	using DarlingServer::RunMode::Mode;
	const std::string all = ",index=off,userxattr", index = ",index=off", none = "";
	const std::string warning = "Mounted the overlay without userxattr: folder renames and re-creation will fail in this prefix\n";
	auto failed = [](int error) { return std::string("Cannot mount overlay: ") + strerror(error) + "\n"; };
	fs::create_directories(dir);

	optionsCase(dir, Mode::Rootless, {}, { all }, true, "", "rootless: userxattr and index=off");
	optionsCase(dir, Mode::Rootless, { EINVAL }, { all, index }, true, warning, "rootless: userxattr refused, index=off kept");
	optionsCase(dir, Mode::Rootless, { EINVAL, EINVAL }, { all, index, none }, true, warning, "rootless: both refused");
	optionsCase(dir, Mode::Rootless, { EINVAL, EINVAL, EINVAL }, { all, index, none }, false, failed(EINVAL), "rootless: all refused");
	optionsCase(dir, Mode::Rootless, { EPERM }, { all }, false, failed(EPERM), "rootless: another error stops at the first try");
	optionsCase(dir, Mode::Rootless, { EINVAL, EPERM }, { all, index }, false, failed(EPERM), "rootless: another error stops at the second try");
	optionsCase(dir, Mode::Rootless, { EINVAL, EINVAL, EPERM }, { all, index, none }, false, failed(EPERM), "rootless: another error at the last try");
	optionsCase(dir, Mode::Root, {}, { index }, true, "", "root: index=off, no userxattr");
	optionsCase(dir, Mode::Root, { EINVAL }, { index, none }, true, "", "root: index=off refused");
	optionsCase(dir, Mode::Root, { EINVAL, EINVAL }, { index, none }, false, failed(EINVAL), "root: all refused");
	optionsCase(dir, Mode::Root, { EPERM }, { index }, false, failed(EPERM), "root: another error stops at the first try");
	optionsCase(dir, Mode::Root, { EINVAL, EPERM }, { index, none }, false, failed(EPERM), "root: another error at the last try");
}

// In a new user namespace: mounts with mountOverlayfs() and renames and re-creates folders. Exits 2
// where such an overlay with user xattrs cannot be had.
static int rootlessCase(const std::string& dir) {
	for (const char* sub: { "/lower/tmp", "/lower/folder", "/upper", "/work", "/probe/upper", "/probe/work", "/probe/merged" })
		fs::create_directories(dir + sub);
	std::ofstream(dir + "/lower/folder/file").put('x');

	pid_t pid = fork();
	if (pid == 0) {
		std::string probe = "lowerdir=" + dir + "/lower,upperdir=" + dir + "/probe/upper,workdir=" + dir + "/probe/work,userxattr";
		if (!enterNamespace() || setxattr((dir + "/probe/upper").c_str(), "user.probe", "", 0, 0) != 0
			|| mount("overlay", (dir + "/probe/merged").c_str(), "overlay", 0, probe.c_str()) != 0)
			_exit(2);
		fails = 0; // the exit status reports this child's checks only
		realMounts = true;
		runMode = DarlingServer::RunMode::Mode::Rootless;
		setupPath = dir + "/setup";
		int upper = open((dir + "/upper").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		int work = open((dir + "/work").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (mountOverlayfs(upper, work) < 0)
			_exit(1);
		const std::string merged = setupPath + "/merged";
		std::error_code error;

		fs::create_directory(merged + "/tmp/new.tmp");
		fs::rename(merged + "/tmp/new.tmp", merged + "/tmp/new", error);
		CHECK(!error, "a new folder in a folder of the install can be renamed");

		fs::remove_all(merged + "/folder", error);
		bool again = !error && fs::create_directory(merged + "/folder", error) && fs::is_empty(merged + "/folder", error);
		CHECK(again, "a deleted folder of the install can be created again, empty");
		std::fflush(stdout);
		_exit(fails ? 1 : 0);
	}
	int status = 0;
	if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return -1;
	return WEXITSTATUS(status);
}

// In a new user namespace: a folder deleted and created again through the rootless overlay is opaque;
// showImageDirectoriesInPrefix() makes the files of a newer image show in it. Exits 2 where such an overlay
// cannot be had.
static int opaqueCase(const std::string& dir) {
	for (const char* sub: { "/lower/Panes/Later", "/upper", "/work", "/work2", "/probe/upper", "/probe/work", "/probe/merged" })
		fs::create_directories(dir + sub);

	pid_t pid = fork();
	if (pid == 0) {
		std::string probe = "lowerdir=" + dir + "/lower,upperdir=" + dir + "/probe/upper,workdir=" + dir + "/probe/work,userxattr";
		if (!enterNamespace() || setxattr((dir + "/probe/upper").c_str(), "user.probe", "", 0, 0) != 0
			|| mount("overlay", (dir + "/probe/merged").c_str(), "overlay", 0, probe.c_str()) != 0)
			_exit(2);
		fails = 0; // the exit status reports this child's checks only
		realMounts = true;
		runMode = DarlingServer::RunMode::Mode::Rootless;
		setupPath = dir + "/setup";
		const std::string merged = setupPath + "/merged";
		int upper = open((dir + "/upper").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		int work = open((dir + "/work").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		int work2 = open((dir + "/work2").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		int mounted = mountOverlayfs(upper, work);
		if (mounted < 0)
			_exit(1);
		// overlayfs marks a folder opaque that is made where a folder of the lower layer was deleted
		fs::remove(merged + "/Panes/Later");
		fs::create_directory(merged + "/Panes/Later");
		close(mounted);
		if (umount(merged.c_str()) != 0)
			_exit(1);
		CHECK(getxattr((dir + "/upper/Panes/Later").c_str(), "user.overlay.opaque", nullptr, 0) >= 0,
			"the rootless overlay marks a re-created folder in user.*");

		std::ofstream(dir + "/lower/Panes/Later/file").put('x'); // a newer image has a file there
		showImageDirectoriesInPrefix(upper);
		if (mountOverlayfs(upper, work2) < 0)
			_exit(1);
		CHECK(fs::exists(merged + "/Panes/Later/file"), "the image's files show in the folder again");
		std::fflush(stdout);
		_exit(fails ? 1 : 0);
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

	optionCases(root + "/options");
	int rootless = rootlessCase(root + "/rootless");
	if (rootless == 2)
		std::printf("SKIP rootless folder renames: no overlay with user xattrs in a new user namespace\n");
	else
		CHECK(rootless == 0, "folders on a real rootless overlay");
	allowRemoval(root + "/rootless");
	allowRemoval(root + "/rootless/probe");
	int opaque = opaqueCase(root + "/opaque");
	if (opaque == 2)
		std::printf("SKIP rootless opaque folders: no overlay with user xattrs in a new user namespace\n");
	else
		CHECK(opaque == 0, "opaque folders on a real rootless overlay");
	for (const char* sub: { "", "/probe" })
		allowRemoval(root + "/opaque" + sub);
	chmod((root + "/opaque/work2/work").c_str(), 0700);

	return fails ? 1 : 0;
}
