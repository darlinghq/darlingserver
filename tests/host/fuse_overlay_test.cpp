// Copyright (C) 2027 Lubos Dolezel
//
// Runs mountFuseOverlayfs() and unmountAfterServer() of src/darlingserver.cpp, cut out with what they use by
// tests/host/extract-static.sh into the file named by FUSE_OVERLAY_INC, with the real fuse-overlayfs in new user
// namespaces. Skipped (77) without that program or where its mount is not allowed.
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <string>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <darlingserver/prefix-setup.hpp>
#include <darlingserver/run-mode.hpp>

namespace fs = std::filesystem;

// what the functions use of the rest of darlingserver
struct PinnedPrefix {
	std::string parent, name;
	int fd = -1;
};
static std::string setupPath, lowerPath;
#define setupDir setupPath.c_str()
namespace DarlingServer::Config {
	static std::string libexecPath() { return lowerPath; }
}
static std::string procFdPath(int fd) { return "/proc/self/fd/" + std::to_string(fd); }
static bool makeSetupDir(const std::string& path) { return mkdir(path.c_str(), 0700) == 0 || errno == EEXIST; }
static int openAsUser(int dirFd, const char* path, int flags, uid_t, gid_t) { return openat(dirFd, path, flags | O_CLOEXEC); }

// the tests look for the program in their own PATH, so that it need not be installed
static char** testEnvironment;
static const char* helper = "fuse-overlayfs";
static int runHelper(const char*, const char* name, const char* flag, const char* options, const char* target, const void*) {
	const char* argv[] = { name, flag, options, target, nullptr };
	environ = testEnvironment;
	return execvp(helper, const_cast<char**>(argv));
}

#define execlp(...) runHelper(__VA_ARGS__)
#include FUSE_OVERLAY_INC
#undef execlp

static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static bool writeFile(const std::string& path, const std::string& text) {
	int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
	bool ok = fd >= 0 && write(fd, text.data(), text.size()) == (ssize_t) text.size();
	if (fd >= 0)
		close(fd);
	return ok;
}

// A new user and mount namespace whose root is the caller: what a rootless container has. Or one that keeps the ids.
static bool enterNamespace(bool asRoot = true) {
	uid_t uid = getuid();
	gid_t gid = getgid();
	return unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0 && writeFile("/proc/self/setgroups", "deny")
		&& writeFile("/proc/self/uid_map", std::to_string(asRoot ? 0 : uid) + " " + std::to_string(uid) + " 1")
		&& writeFile("/proc/self/gid_map", std::to_string(asRoot ? 0 : gid) + " " + std::to_string(gid) + " 1")
		&& mount(nullptr, "/", nullptr, MS_REC | MS_SLAVE, nullptr) == 0;
}

static int inChild(const std::function<int()>& run) {
	pid_t pid = fork();
	if (pid == 0) {
		fails = 0; // the exit status reports this child's checks only
		int result = run();
		std::fflush(stdout);
		_exit(result);
	}
	int status = 0;
	return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// Mounts a prefix called name in dir; with what the function prints in message.
static int mountPrefix(const std::string& dir, const std::string& name, std::string& message, int launcherPipe = -1) {
	for (const std::string& path: { dir + "/lower/folder", dir + "/home/" + name + ".workdir/private", dir + "/home/" + name, dir + "/setup" })
		fs::create_directories(path);
	writeFile(dir + "/lower/folder/file", "x");
	setupPath = dir + "/setup";
	lowerPath = dir + "/lower";
	PinnedPrefix prefix{ dir + "/home", name, open((dir + "/home/" + name).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
	int work = open((dir + "/home/" + name + ".workdir/private").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	std::string log = dir + "/stderr";
	int saved = fcntl(2, F_DUPFD_CLOEXEC, 3), out = open(log.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	dup2(out, 2);
	int merged = mountFuseOverlayfs(prefix, work, 0, 0, launcherPipe);
	dup2(saved, 2);
	close(saved);
	char text[2048] = {0};
	message.assign(text, pread(out, text, sizeof(text) - 1, 0) > 0 ? strlen(text) : 0);
	close(out);
	close(prefix.fd);
	close(work);
	return merged;
}

static bool bindSocket(const std::string& path) {
	struct sockaddr_un address = {};
	address.sun_family = AF_UNIX;
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	std::string name = path.size() < sizeof(address.sun_path) ? path : "";
	std::strcpy(address.sun_path, name.c_str());
	bool ok = bind(fd, (struct sockaddr*) &address, sizeof(address)) == 0;
	close(fd);
	return ok;
}

static bool sharedMount() { return fs::exists(setupPath + "/base/") && !fs::exists(setupPath + "/upper"); }

static pid_t processNamed(const char* name, const std::string& argument) {
	DIR* proc = opendir("/proc");
	pid_t found = 0;
	while (struct dirent* entry = readdir(proc)) {
		pid_t pid = atoi(entry->d_name);
		std::string comm, arguments;
		if (pid <= 0)
			continue;
		std::getline(std::ifstream("/proc/" + std::to_string(pid) + "/comm"), comm);
		std::getline(std::ifstream("/proc/" + std::to_string(pid) + "/cmdline"), arguments, '\n');
		if (comm == name && arguments.find(argument) != std::string::npos)
			found = pid;
	}
	closedir(proc);
	return found;
}

static bool gone(pid_t pid) {
	for (int i = 0; i < 1000 && kill(pid, 0) == 0; i++)
		usleep(10000);
	return kill(pid, 0) != 0;
}

// A server that is killed while a program of its container still writes.
static int endCase(const std::string& dir) {
	int pipeFds[2], ready[2], go[2];
	if (pipe2(ready, O_CLOEXEC) != 0 || pipe2(go, O_CLOEXEC) != 0 || pipe(pipeFds) != 0)
		return 1;
	pid_t server = fork();
	if (server == 0) {
		std::string message;
		close(pipeFds[0]);
		int merged = enterNamespace() ? mountPrefix(dir, "p", message, pipeFds[1]) : -1;
		if (merged < 0)
			_exit(1);
		unmountAfterServer(merged, pipeFds[1]);
		close(pipeFds[1]);
		pid_t guest = fork();
		if (guest == 0) {
			dup2(go[0], 0);
			dup2(ready[1], 1);
			if (fchdir(merged) == 0)
				execl("/bin/sh", "sh", "-c", "exec 3> folder/new; printf r; read line; head -c 4194304 /dev/zero >&3", nullptr);
			_exit(1);
		}
		char path[64];
		snprintf(path, sizeof(path), "/proc/self/task/%d/children", (int) getpid());
		int first = 0;
		std::ifstream(path) >> first;
		write(ready[1], first == guest ? "f" : "x", 1);
		pause();
		_exit(0);
	}
	close(pipeFds[1]);
	char bytes[2] = {0};
	read(ready[0], bytes, 1);
	read(ready[0], bytes + 1, 1);
	CHECK(strchr("rf", bytes[0]) && strchr("rf", bytes[1]), "the process started after the mount is the server's first child");
	struct pollfd pfd = { pipeFds[0], POLLIN, 0 };
	CHECK(poll(&pfd, 1, 2000) == 1 && (pfd.revents & POLLHUP), "no process keeps the launcher's pipe");
	pid_t process = processNamed("fuse-overlayfs", dir), keeper = processNamed("darling-overlay", "");
	CHECK(process > 0 && keeper > 0, "fuse-overlayfs runs, and the process that unmounts it");

	kill(server, SIGKILL);
	waitpid(server, nullptr, 0);
	CHECK(keeper > 0 && gone(keeper), "the prefix is unmounted after the server was killed");
	usleep(100000);
	CHECK(kill(process, 0) == 0, "fuse-overlayfs still serves the program that has a file open");
	write(go[1], "\n", 1);
	CHECK(gone(process), "fuse-overlayfs exits after the program");
	std::error_code error;
	CHECK(fs::file_size(dir + "/home/p/folder/new", error) == 4194304, "everything written is in the prefix");
	return fails ? 1 : 0;
}

int main(int argc, char** argv) {
	if (argc != 2)
		return 2;
	setvbuf(stdout, nullptr, _IONBF, 0);
	testEnvironment = environ;
	const std::string root = argv[1];
	std::string message;

	int available = inChild([&] {
		if (!enterNamespace())
			return 77;
		int merged = mountPrefix(root + "/probe", "p", message);
		std::fprintf(stderr, "%s", message.c_str());
		return merged < 0 ? 77 : 0;
	});
	if (available != 0) {
		std::printf("SKIP: this process cannot mount fuse-overlayfs in a new user namespace\n");
		return available == 77 ? 77 : 1;
	}

	fails += inChild([&] {
		const std::string dir = root + "/one", merged = dir + "/home/p";
		if (!enterNamespace() || mountPrefix(dir, "p", message) < 0)
			return 1;
		CHECK(sharedMount() && message.find("Warning") == std::string::npos, "the prefix and its work directory are in one mount");
		CHECK(mkdir((merged + "/new").c_str(), 0755) == 0, "a folder can be made");
		CHECK(mkfifo((merged + "/folder/fifo").c_str(), 0600) == 0, "a fifo can be made in a folder of the lower layer");
		CHECK(chdir((merged + "/folder").c_str()) == 0 && bindSocket("socket"), "a socket can be bound");
		CHECK(rename((merged + "/new").c_str(), (merged + "/renamed").c_str()) == 0, "a folder can be renamed");
		return fails;
	});
	fails += inChild([&] {
		const std::string dir = root + "/below";
		fs::create_directories(dir + "/home/other");
		// the inner namespace may not leave a mount of the outer one out of a bind mount
		if (!enterNamespace(false) || mount("tmpfs", (dir + "/home/other").c_str(), "tmpfs", 0, nullptr) != 0 || !enterNamespace())
			return 1;
		int merged = mountPrefix(dir, "p", message);
		CHECK(merged >= 0 && sharedMount() && mkdir((dir + "/home/p/new").c_str(), 0755) == 0, "a mount next to the prefix is no obstacle");
		return fails;
	});
	fails += inChild([&] {
		const std::string dir = root + "/mountpoint", prefix = dir + "/home/p";
		fs::create_directories(prefix);
		if (!enterNamespace() || mount("tmpfs", prefix.c_str(), "tmpfs", 0, nullptr) != 0)
			return 1;
		int merged = mountPrefix(dir, "p", message);
		CHECK(merged >= 0 && !sharedMount() && fs::exists(prefix + "/folder/file") && message.find("Warning: the prefix and its work directory") != std::string::npos, "a prefix on a filesystem of its own is mounted as before");
		return fails;
	});
	fails += inChild([&] {
		const std::string dir = root + "/link";
		fs::create_directories(dir + "/home");
		fs::create_directories(dir + "/elsewhere");
		fs::create_directory_symlink(dir + "/elsewhere", dir + "/home/p");
		int merged = enterNamespace() ? mountPrefix(dir, "p", message) : -1;
		CHECK(merged >= 0 && !sharedMount() && fs::exists(dir + "/elsewhere/folder/file") && message.find("Warning: the prefix and its work directory") != std::string::npos, "a prefix that is a symbolic link is mounted as before");
		return fails;
	});
	fails += inChild([&] {
		const std::string dir = root + "/name", name = "p,q:r\\s";
		int merged = enterNamespace() ? mountPrefix(dir, name, message) : -1;
		CHECK(merged >= 0 && !sharedMount() && fs::exists(dir + "/home/" + name + "/folder/file") && message.find("Warning: the prefix and its work directory") != std::string::npos, "a prefix with a name that options can't carry is mounted as before");
		return fails;
	});
	fails += inChild([&] {
		if (!enterNamespace())
			return 1;
		helper = "/nonexistent/fuse-overlayfs";
		int merged = mountPrefix(root + "/missing", "p", message);
		CHECK(merged < 0 && message.find("Failed to run fuse-overlayfs: No such file") != std::string::npos, "a program that is missing is named");
		return fails;
	});
	fails += inChild([&] { return endCase(root + "/end"); });

	std::printf("%s\n", fails ? "FAILED" : "all passed");
	return fails ? 1 : 0;
}
