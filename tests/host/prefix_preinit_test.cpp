// Copyright (C) 2026 Lubos Dolezel
//
// Runs wipeDir() and darlingPreInit() of src/darlingserver.cpp, cut out by
// tests/host/extract-static.sh into the file named by PREFIX_PREINIT_INC, on prefixes created in the
// private directory given as the argument: /var/tmp keeps its files across container starts, as on
// macOS, while /var/run is emptied without following symbolic links out of it.
// With "mounts" before the directory, it checks in a private user and mount namespace that nothing
// mounted under /var/run is emptied, and exits 77 where such a namespace cannot be made.
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sched.h>
#include <string>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifdef PREFIX_PREINIT_NO_OPENAT2
#undef SYS_openat2
#endif
#include PREFIX_PREINIT_INC

static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static void writeFile(const std::string& path, const char* content) {
	FILE* f = fopen(path.c_str(), "w");
	if (f) {
		fputs(content, f);
		fclose(f);
	}
}

static std::string readFile(const std::string& path) {
	char buf[256] = {};
	FILE* f = fopen(path.c_str(), "r");
	if (!f)
		return "<missing>";
	size_t n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	return std::string(buf, n);
}

static bool isEmptyDir(const std::string& path) {
	DIR* d = opendir(path.c_str());
	if (!d)
		return false;
	int entries = 0;
	while (struct dirent* e = readdir(d))
		if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
			entries++;
	closedir(d);
	return entries == 0;
}

// the server passes the descriptor it already holds on the prefix
static void containerStart(const std::string& prefix) {
	int fd = open(prefix.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	darlingPreInit(fd);
	close(fd);
}

// `varLink`: the prefix's var is a symbolic link to private/var, as in an installed prefix
static void checkLayout(const std::string& base, bool varLink) {
	std::string prefix = base + (varLink ? "/linked" : "/direct");
	std::string var = prefix + (varLink ? "/private/var" : "/var");
	std::string outside = prefix + "-outside";
	mkdir(prefix.c_str(), 0700);
	if (varLink) {
		mkdir((prefix + "/private").c_str(), 0700);
		symlink("private/var", (prefix + "/var").c_str());
	}
	mkdir(var.c_str(), 0700);
	mkdir((var + "/tmp").c_str(), 0700);
	mkdir((var + "/tmp/nested").c_str(), 0700);
	mkdir((var + "/run").c_str(), 0700);
	mkdir(outside.c_str(), 0700);
	writeFile(var + "/tmp/saved", "kept");
	writeFile(var + "/tmp/nested/saved", "kept too");
	writeFile(outside + "/sentinel", "untouched");

	const char* layout = varLink ? " (var -> private/var)" : " (plain var)";
	for (int start = 1; start <= 2; start++) {
		mkdir((var + "/run/daemon").c_str(), 0700);
		writeFile(var + "/run/daemon/pid", "123");
		writeFile(var + "/run/stale.pid", "456");
		symlink(outside.c_str(), (var + "/run/link-out").c_str());

		containerStart(prefix);

		std::string n = " after start " + std::to_string(start) + layout;
		CHECK(readFile(var + "/tmp/saved") == "kept", ("a file in /var/tmp is kept" + n).c_str());
		CHECK(readFile(var + "/tmp/nested/saved") == "kept too", ("a nested file in /var/tmp is kept" + n).c_str());
		CHECK(isEmptyDir(var + "/run"), ("/var/run is emptied" + n).c_str());
		CHECK(readFile(outside + "/sentinel") == "untouched", ("a symbolic link in /var/run is removed, not followed" + n).c_str());
	}
}

static bool exists(const std::string& path) {
	struct stat st;
	return lstat(path.c_str(), &st) == 0;
}

static int openDescriptors() {
	int count = 0;
	DIR* d = opendir("/proc/self/fd");
	while (d && readdir(d))
		count++;
	if (d)
		closedir(d);
	return count;
}

// runs darlingPreInit() and returns what it printed to stderr
static std::string preInit(const std::string& prefix) {
	int log = memfd_create("stderr", 0);
	int saved = dup(STDERR_FILENO);
	dup2(log, STDERR_FILENO);
	int before = openDescriptors();
	containerStart(prefix);
	int after = openDescriptors();
	dup2(saved, STDERR_FILENO);
	close(saved);
	char buf[4096] = {};
	ssize_t n = pread(log, buf, sizeof(buf) - 1, 0);
	close(log);
	std::fputs(buf, stderr);
	CHECK(before == after, ("no descriptor is left open for " + prefix).c_str());
	return std::string(buf, n > 0 ? n : 0);
}

static int lines(const std::string& text) {
	int count = 0;
	for (char c : text)
		count += c == '\n';
	return count;
}

// makes every directory of `path` below `base`
static void makeDirs(const std::string& base, const std::string& path) {
	for (size_t i = path.find('/'); ; i = path.find('/', i + 1)) {
		mkdir((base + "/" + path.substr(0, i)).c_str(), 0700);
		if (i == std::string::npos)
			return;
	}
}

// A link in the way of /var/run, whether it leads out of the prefix or elsewhere in it, is not
// followed. `link` is replaced by a link to `target`; `file` is what following it would delete.
static void checkLink(const std::string& base, const char* name, const char* link, const std::string& target, const char* file) {
	std::string prefix = base + "/link-" + name;
	mkdir(prefix.c_str(), 0700);
	std::string parent = link;
	parent = parent.find('/') == std::string::npos ? "" : parent.substr(0, parent.rfind('/'));
	if (!parent.empty())
		makeDirs(prefix, parent);
	std::string targetDir = target[0] == '/' ? target : prefix + "/" + parent + "/" + target;
	if (std::string(link).rfind("private", 0) == 0)
		symlink("private/var", (prefix + "/var").c_str());
	mkdir(targetDir.c_str(), 0700);
	if (strchr(file, '/'))
		makeDirs(targetDir, std::string(file).substr(0, std::string(file).rfind('/')));
	writeFile(targetDir + "/" + file, "untouched");
	symlink(target.c_str(), (prefix + "/" + link).c_str());

	preInit(prefix);
	CHECK(readFile(targetDir + "/" + file) == "untouched", ("nothing is deleted through " + std::string(name)).c_str());
}

static void checkLinks(const std::string& base) {
	checkLink(base, "run", "private/var/run", base + "/out-run", "sentinel");
	checkLink(base, "run-relative", "private/var/run", "../../kept", "sentinel");
	checkLink(base, "plain-run", "var/run", base + "/out-plain", "sentinel");
	checkLink(base, "var", "var", base + "/out-var", "run/sentinel");
	checkLink(base, "private-var", "private/var", base + "/out-private-var", "run/sentinel");
	checkLink(base, "private", "private", base + "/out-private", "var/run/sentinel");
}

// Trees whose paths pass 4096 bytes are removed; one nested past the bound is left with a message.
static void checkDeep(const std::string& base, int levels, bool removed) {
	std::string prefix = base + "/deep-" + std::to_string(levels);
	mkdir(prefix.c_str(), 0700);
	makeDirs(prefix, "private/var/run");
	symlink("private/var", (prefix + "/var").c_str());
	int fd = open((prefix + "/private/var/run").c_str(), O_RDONLY | O_DIRECTORY);
	std::string name(200, 'd');
	for (int i = 0; i < levels; i++) {
		mkdirat(fd, name.c_str(), 0700);
		int child = openat(fd, name.c_str(), O_RDONLY | O_DIRECTORY);
		close(fd);
		fd = child;
	}
	CHECK(fd >= 0, "the deep tree is made");
	close(fd);

	std::string log = preInit(prefix);
	CHECK(exists(prefix + "/private/var/run/" + name) != removed, ("a tree of " + std::to_string(levels) + " levels").c_str());
	CHECK(removed ? log.empty() : lines(log) == 1, "one message for a tree that is too deep, none otherwise");
}

static bool writeProc(const char* path, const std::string& text) {
	int fd = open(path, O_WRONLY);
	bool ok = fd >= 0 && write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
	if (fd >= 0)
		close(fd);
	return ok;
}

static bool privateMountNamespace() {
	std::string uid = "0 " + std::to_string(getuid()) + " 1";
	std::string gid = "0 " + std::to_string(getgid()) + " 1";
	return unshare(CLONE_NEWUSER | CLONE_NEWNS) == 0 && writeProc("/proc/self/setgroups", "deny") &&
		writeProc("/proc/self/uid_map", uid) && writeProc("/proc/self/gid_map", gid) &&
		mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0;
}

// Another filesystem, a bind mount from the same one and a mounted file below /var/run, then
// /var/run as a mount point itself
static void checkMounts(const std::string& base, bool varLink) {
	std::string prefix = base + (varLink ? "/mounts-linked" : "/mounts-direct");
	std::string var = varLink ? "private/var" : "var";
	std::string run = prefix + "/" + var + "/run";
	std::string outside = prefix + "-outside";
	mkdir(prefix.c_str(), 0700);
	makeDirs(prefix, var + "/run/tmpfs");
	if (varLink)
		symlink("private/var", (prefix + "/var").c_str());
	mkdir((run + "/bound").c_str(), 0700);
	mkdir(outside.c_str(), 0700);
	writeFile(outside + "/sentinel", "untouched");
	writeFile(run + "/boundfile", "hidden");
	writeFile(run + "/stale.pid", "1");
	CHECK(mount("tmpfs", (run + "/tmpfs").c_str(), "tmpfs", 0, nullptr) == 0, "mount a tmpfs");
	writeFile(run + "/tmpfs/sentinel", "untouched");
	CHECK(mount(outside.c_str(), (run + "/bound").c_str(), nullptr, MS_BIND, nullptr) == 0, "bind a directory");
	CHECK(mount((outside + "/sentinel").c_str(), (run + "/boundfile").c_str(), nullptr, MS_BIND, nullptr) == 0, "bind a file");

	std::string log = preInit(prefix);
	const char* layout = varLink ? " (var -> private/var)" : " (plain var)";
	CHECK(!exists(run + "/stale.pid"), (std::string("other files are removed") + layout).c_str());
	CHECK(readFile(run + "/tmpfs/sentinel") == "untouched", (std::string("another filesystem is kept") + layout).c_str());
	CHECK(readFile(outside + "/sentinel") == "untouched", (std::string("bind mounts are kept") + layout).c_str());
	CHECK(exists(run + "/boundfile"), (std::string("a mounted file is kept") + layout).c_str());
	CHECK(lines(log) == 1 && log.find("(2 skipped)") != std::string::npos,
		(std::string("one message counts the mounted directories") + layout).c_str());

	CHECK(mount("tmpfs", run.c_str(), "tmpfs", 0, nullptr) == 0, "mount over /var/run");
	writeFile(run + "/sentinel", "untouched");
	log = preInit(prefix);
	CHECK(readFile(run + "/sentinel") == "untouched", (std::string("a mounted /var/run is kept") + layout).c_str());
	CHECK(lines(log) == 1, (std::string("one message for a mounted /var/run") + layout).c_str());
}

int main(int argc, char** argv) {
	bool mounts = argc == 3 && strcmp(argv[1], "mounts") == 0;
	if ((argc != 2 && !mounts) || argv[argc - 1][0] != '/') {
		std::fprintf(stderr, "usage: %s [mounts] <absolute-private-directory>\n", argv[0]);
		return 2;
	}
	std::string base = argv[argc - 1];
	if (mounts) {
		if (!privateMountNamespace()) {
			std::printf("SKIP: no private user and mount namespace: %s\n", strerror(errno));
			return 77;
		}
		checkMounts(base, false);
		checkMounts(base, true);
	} else {
		checkLayout(base, false);
		checkLayout(base, true);
		checkLinks(base);
		checkDeep(base, 30, true);
		checkDeep(base, 70, false);
	}

	if (fails) {
		std::printf("%d check(s) failed\n", fails);
		return 1;
	}
	std::printf("all checks passed\n");
	return 0;
}
