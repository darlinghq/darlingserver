// Root-mode prefix setup helpers (src/prefix-setup.cpp, compiled unchanged), run as an ordinary user.
// The argument is a new private directory to work in.
#include <darlingserver/prefix-setup.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <signal.h>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

using namespace DarlingServer::PrefixSetup;
static int fails;
#define CHECK(c, what) do { int ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static void testOptionPaths() {
	CHECK(isPlainOptionPath("/home/user/.darling"), "an ordinary prefix path is accepted");
	CHECK(isPlainOptionPath("/usr/local/libexec/darling"), "the default lower directory is accepted");
	CHECK(isPlainOptionPath("/home/user/my darling=1/x.workdir"), "spaces and '=' are accepted");
	CHECK(isPlainOptionPath("/proc/self/fd/12"), "a descriptor path is accepted");
	CHECK(!isPlainOptionPath("/home/user/a,upperdir=/etc"), "a comma (option separator) is refused");
	CHECK(!isPlainOptionPath("/home/user/a,"), "a trailing comma is refused");
	CHECK(!isPlainOptionPath("/home/user/a:/root"), "a colon (lower layer separator) is refused");
	CHECK(!isPlainOptionPath("/home/user/a\\,b"), "a backslash (escape) is refused");
	CHECK(!isPlainOptionPath("/home/user/a\nb"), "a newline is refused");
	CHECK(!isPlainOptionPath("/home/user/a\tb"), "a tab is refused");
	CHECK(!isPlainOptionPath("/home/user/a\x7f"), "DEL is refused");
	CHECK(!isPlainOptionPath(std::string("/home/user/a\0b", 14)), "an embedded NUL is refused");
	CHECK(!isPlainOptionPath(""), "an empty path is refused");
	CHECK(!isPlainOptionPath("relative/path"), "a relative path is refused");
	CHECK(isPlainOptionPath("/home/us\xc3\xa9r/.darling"), "UTF-8 bytes are accepted");
}

static void testSplitPath() {
	std::string parent, name;
	CHECK(splitPath("/home/user/.darling", parent, name) && parent == "/home/user" && name == ".darling", "a prefix splits into its directory and name");
	CHECK(splitPath("/home/user/.darling//", parent, name) && parent == "/home/user" && name == ".darling", "trailing slashes are ignored");
	CHECK(splitPath("/home//user//.darling", parent, name) && parent == "/home//user" && name == ".darling", "doubled slashes before the name are dropped");
	CHECK(splitPath("/darling", parent, name) && parent == "/" && name == "darling", "a prefix in / has / as its directory");
	CHECK(!splitPath("/", parent, name), "/ itself is refused");
	CHECK(!splitPath("///", parent, name), "only slashes are refused");
	CHECK(!splitPath("", parent, name), "an empty path is refused");
	CHECK(!splitPath("home/user/.darling", parent, name), "a relative path is refused");
	CHECK(!splitPath("/home/user/..", parent, name), "a last component of .. is refused");
	CHECK(!splitPath("/home/user/.", parent, name), "a last component of . is refused");
}

static struct stat dirStat(uid_t uid, gid_t gid, mode_t mode) {
	struct stat st;
	memset(&st, 0, sizeof(st));
	st.st_uid = uid;
	st.st_gid = gid;
	st.st_mode = S_IFDIR | mode;
	return st;
}

static void testDirChecks() {
	CHECK(prefixDirAcceptable(dirStat(1000, 1000, 0700), 1000, 1000), "a 0700 prefix of the user is accepted");
	CHECK(prefixDirAcceptable(dirStat(1000, 100, 0755), 1000, 1000), "a 0755 prefix of the user is accepted");
	CHECK(prefixDirAcceptable(dirStat(1000, 1000, 0775), 1000, 1000), "a group-writable prefix with the user's own group is accepted");
	CHECK(!prefixDirAcceptable(dirStat(1000, 100, 0775), 1000, 1000), "a group-writable prefix with another group is refused");
	CHECK(!prefixDirAcceptable(dirStat(1000, 1000, 0757), 1000, 1000), "a world-writable prefix is refused");
	CHECK(!prefixDirAcceptable(dirStat(1001, 1000, 0700), 1000, 1000), "another user's prefix is refused");
	CHECK(!prefixDirAcceptable(dirStat(0, 0, 0755), 1000, 1000), "root's directory is refused as a user's prefix");
	CHECK(prefixDirAcceptable(dirStat(0, 0, 0755), 0, 0), "root's own prefix is accepted for root");
	struct stat file = dirStat(1000, 1000, 0700);
	file.st_mode = S_IFREG | 0700;
	CHECK(!prefixDirAcceptable(file, 1000, 1000), "a file is refused as the prefix");

	CHECK(workDirAcceptable(dirStat(1000, 1000, 0755), 1000), "the user's work directory is accepted");
	CHECK(workDirAcceptable(dirStat(0, 0, 0755), 1000), "a 0755 work directory of root (older launchers) is accepted");
	CHECK(!workDirAcceptable(dirStat(0, 0, 0775), 1000), "a group-writable work directory of root is refused");
	CHECK(!workDirAcceptable(dirStat(0, 0, 01777), 1000), "a world-writable work directory of root is refused");
	CHECK(!workDirAcceptable(dirStat(1001, 1001, 0755), 1000), "another user's work directory is refused");

	CHECK(privateRootDirAcceptable(dirStat(0, 0, 0700)), "a 0700 directory of root is private");
	CHECK(!privateRootDirAcceptable(dirStat(0, 0, 0750)), "a group-readable directory of root is not private");
	CHECK(!privateRootDirAcceptable(dirStat(1000, 1000, 0700)), "a user's directory is not root's private one");
}

// test fixtures in the private directory

static std::string base;

static std::string at(const std::string& rel) {
	return base + "/" + rel;
}

static void mkdirs(const std::string& rel, mode_t mode = 0755) {
	if (mkdir(at(rel).c_str(), mode) != 0 || chmod(at(rel).c_str(), mode) != 0) {
		std::perror(rel.c_str());
		std::exit(2);
	}
}

static void writeFile(const std::string& rel, const char* contents, mode_t mode, time_t mtime) {
	int fd = open(at(rel).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0 || write(fd, contents, strlen(contents)) != (ssize_t)strlen(contents) || fchmod(fd, mode) != 0) {
		std::perror(rel.c_str());
		std::exit(2);
	}
	struct timespec times[] = { { mtime, 0 }, { mtime, 0 } };
	futimens(fd, times);
	close(fd);
}

static void makeLink(const char* target, const std::string& rel, time_t mtime) {
	if (symlink(target, at(rel).c_str()) != 0) {
		std::perror(rel.c_str());
		std::exit(2);
	}
	struct timespec times[] = { { mtime, 0 }, { mtime, 0 } };
	utimensat(AT_FDCWD, at(rel).c_str(), times, AT_SYMLINK_NOFOLLOW);
}

static std::string readFile(const std::string& rel) {
	std::string contents;
	FILE* f = std::fopen(at(rel).c_str(), "r");
	if (!f) {
		return "<missing>";
	}
	char buf[256];
	size_t n;
	while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) {
		contents.append(buf, n);
	}
	std::fclose(f);
	return contents;
}

static bool lstatOk(const std::string& rel, struct stat& st) {
	return lstat(at(rel).c_str(), &st) == 0;
}

static bool exists(const std::string& rel) {
	struct stat st;
	return lstatOk(rel, st);
}

static mode_t modeOf(const std::string& rel) {
	struct stat st;
	return lstatOk(rel, st) ? (st.st_mode & 07777) : 0;
}

static std::string linkTarget(const std::string& rel) {
	char buf[256];
	ssize_t n = readlink(at(rel).c_str(), buf, sizeof(buf) - 1);
	return n < 0 ? std::string("<none>") : std::string(buf, n);
}

static int openDir(const std::string& rel) {
	int fd = open(at(rel).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		std::perror(rel.c_str());
		std::exit(2);
	}
	return fd;
}

// What the walks must never touch: a directory outside the upper tree, with a file in it, that
// symbolic links planted in the upper tree point at.
static void makeOutside(const std::string& dir) {
	mkdirs(dir);
	writeFile(dir + "/victim", "untouched", 0600, 1000);
}

static bool outsideUntouched(const std::string& dir, const char* what) {
	struct stat st;
	bool ok = readFile(dir + "/victim") == "untouched" && lstatOk(dir + "/victim", st) && (st.st_mode & 07777) == 0600 && st.st_mtime == 1000;
	// nothing new appeared there either
	ok = ok && !exists(dir + "/sub") && !exists(dir + "/file") && !exists(dir + "/link") && !exists(dir + "/ro");
	CHECK(ok, what);
	return ok;
}

static void testMirror() {
	mkdirs("m");
	mkdirs("m/lower");
	mkdirs("m/lower/sub");
	mkdirs("m/lower/sub/deeper", 0750);
	mkdirs("m/lower/ro");
	mkdirs("m/lower/ro/inner", 0700);
	chmod(at("m/lower/ro").c_str(), 0555);
	mkdirs("m/lower/redirected");
	mkdirs("m/lower/redirected/sub");
	writeFile("m/lower/file", "x", 0644, 1000);
	makeLink("sub", "m/lower/link", 1000);
	mkdirs("m/upper");
	makeOutside("m/outside");
	// where the lower tree has a directory, the user's tree has a link out of it
	makeLink("../outside", "m/upper/redirected", 1000);
	mkdirs("m/upper/sub", 0700);

	int lower = openDir("m/lower"), upper = openDir("m/upper");
	mirrorDirectories(lower, upper);
	close(lower);
	close(upper);

	CHECK(modeOf("m/upper/sub/deeper") == 0750, "a missing directory is created with the lower mode");
	CHECK(modeOf("m/upper/sub") == 0700, "an existing directory keeps its mode");
	CHECK(modeOf("m/upper/ro") == 0555 && modeOf("m/upper/ro/inner") == 0700, "a read-only directory gets its mode after its subdirectories");
	CHECK(!exists("m/upper/file") && !exists("m/upper/link"), "files and links are not mirrored");
	CHECK(linkTarget("m/upper/redirected") == "../outside", "a link in the user's tree stays as it is");
	outsideUntouched("m/outside", "mirroring does not follow a link in the user's tree");
	chmod(at("m/upper/ro").c_str(), 0755);
	chmod(at("m/lower/ro").c_str(), 0755);
}

// A directory of the prefix that the user cannot write to (the guest's root took it over) does not make the update fail
// or complain: the new directory below it stays the image's, the user's own directories elsewhere are still mirrored.
static void testMirrorUnwritableDirectory() {
	mkdirs("u");
	mkdirs("u/lower");
	mkdirs("u/lower/System");
	mkdirs("u/lower/System/Frameworks");
	mkdirs("u/lower/System/Frameworks/New.framework");
	mkdirs("u/lower/System/Frameworks/New.framework/Versions");
	mkdirs("u/lower/Other");
	mkdirs("u/lower/Other/New.framework");
	mkdirs("u/upper");
	mkdirs("u/upper/System");
	mkdirs("u/upper/System/Frameworks", 0555);
	mkdirs("u/upper/Other");

	// what the update prints goes to a file
	std::fflush(stderr);
	int saved = dup(STDERR_FILENO);
	int log = open(at("u/messages").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
	dup2(log, STDERR_FILENO);
	close(log);
	int lower = openDir("u/lower"), upper = openDir("u/upper");
	mirrorDirectories(lower, upper);
	close(lower);
	close(upper);
	std::fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);

	CHECK(!exists("u/upper/System/Frameworks/New.framework"), "a directory is not created below one the user cannot write to");
	CHECK(readFile("u/messages").empty(), "and the update does not report it as an error");
	CHECK(exists("u/upper/Other/New.framework"), "a missing directory below a writable one is still created");
	chmod(at("u/upper/System/Frameworks").c_str(), 0755);
}

// A directory the prefix made where the image had none is marked opaque by overlayfs; once the image has a
// directory there, the mark goes, at any depth. The test uses a mark an ordinary user can set.
static void testShowImageDirectories() {
	const char* mark = "user.overlay.opaque";
	mkdirs("o");
	mkdirs("o/lower");
	mkdirs("o/lower/Panes");
	mkdirs("o/lower/Panes/A.pane");
	mkdirs("o/lower/redirected");
	mkdirs("o/upper");
	mkdirs("o/upper/Panes");
	mkdirs("o/upper/Panes/A.pane");
	mkdirs("o/upper/Own");
	writeFile("o/upper/Panes/user-file", "x", 0644, 1000);
	makeOutside("o/outside");
	mkdirs("o/outside/dir");
	makeLink("../outside/dir", "o/upper/redirected", 1000);
	const char* marked[] = { "o/upper/Panes", "o/upper/Panes/A.pane", "o/upper/Own", "o/outside/dir" };
	for (const char* rel: marked) {
		if (setxattr(at(rel).c_str(), mark, "y", 1, 0) != 0) {
			std::printf("SKIP opaque marks: no user extended attributes here\n");
			return;
		}
	}

	int lower = openDir("o/lower"), upper = openDir("o/upper");
	showImageDirectories(lower, upper, mark);
	close(lower);
	close(upper);

	auto isMarked = [mark](const char* rel) { return getxattr(at(rel).c_str(), mark, nullptr, 0) >= 0; };
	CHECK(!isMarked("o/upper/Panes") && !isMarked("o/upper/Panes/A.pane"), "directories the image has are no longer opaque");
	CHECK(isMarked("o/upper/Own"), "a directory the image does not have keeps its mark");
	CHECK(isMarked("o/outside/dir"), "a link in the user's tree is not followed");
	CHECK(exists("o/upper/Panes/user-file"), "the user's entries stay");
}

// The files of /etc that are changed in place become the user's own; what the user has is kept.
static void testMirrorEditedFiles() {
	mkdirs("e");
	for (const char* dir: { "e/lower", "e/lower/private", "e/lower/private/etc", "e/new", "e/new/private",
			"e/new/private/etc", "e/used", "e/used/private", "e/used/private/etc", "e/linked", "e/linked/private", "e/none" }) {
		mkdirs(dir);
	}
	writeFile("e/lower/private/etc/shells", "/bin/sh\n", 0644, 2000);
	writeFile("e/lower/private/etc/hosts", "127.0.0.1 localhost\n", 0644, 2000);
	writeFile("e/lower/private/etc/services", "ssh 22/tcp\n", 0644, 2000);
	writeFile("e/used/private/etc/shells", "edited\n", 0600, 1000);
	makeOutside("e/outside");
	makeLink("../../../outside/victim", "e/used/private/etc/hosts", 1000);
	makeLink("../../outside", "e/linked/private/etc", 1000);

	int lower = openDir("e/lower");
	for (const char* prefix: { "e/new", "e/used", "e/linked", "e/none" }) {
		int upper = openDir(prefix);
		mirrorEditedFiles(lower, upper);
		close(upper);
	}
	close(lower);

	int shells = open(at("e/new/private/etc/shells").c_str(), O_WRONLY | O_APPEND);
	CHECK(shells >= 0 && write(shells, "/bin/new\n", 9) == 9, "the user can add to the prefix's shells");
	close(shells);
	CHECK(readFile("e/new/private/etc/shells") == "/bin/sh\n/bin/new\n" && modeOf("e/new/private/etc/shells") == 0644, "which began as the image's");
	CHECK(readFile("e/lower/private/etc/shells") == "/bin/sh\n", "the image's file does not change");
	CHECK(readFile("e/new/private/etc/hosts") == "127.0.0.1 localhost\n", "hosts is copied too");
	CHECK(!exists("e/new/private/etc/services"), "other files stay the image's");
	CHECK(readFile("e/used/private/etc/shells") == "edited\n" && modeOf("e/used/private/etc/shells") == 0600, "a file the prefix has is kept, also an older one");
	CHECK(linkTarget("e/used/private/etc/hosts") == "../../../outside/victim", "so is a link");
	CHECK(!exists("e/none/private"), "a prefix without /private/etc gets none");
	CHECK(!exists("e/outside/shells") && !exists("e/outside/hosts"), "an /etc that is a link is not followed");
	outsideUntouched("e/outside", "copying the edited files does not follow a link");
}

static void testCopy() {
	mkdirs("c");
	mkdirs("c/lower");
	mkdirs("c/lower/dir", 0750);
	writeFile("c/lower/dir/file", "lower file", 0640, 2000);
	makeLink("file", "c/lower/dir/link", 2000);
	writeFile("c/lower/newer", "lower newer", 0644, 3000);
	writeFile("c/lower/older", "lower older", 0644, 1500);
	writeFile("c/lower/same", "lower same", 0755, 2000);
	writeFile("c/lower/setid", "lower setid", 02755, 2000);
	writeFile("c/lower/setid-same", "lower setid", 02755, 2000);
	writeFile("c/lower/linked", "lower linked", 0644, 2000);
	writeFile("c/lower/kind", "lower kind", 0644, 2000);
	mkdirs("c/lower/redirected");
	writeFile("c/lower/redirected/file", "lower redirected", 0644, 2000);
	writeFile("c/lower/through-link", "lower through", 0644, 3000);
	// where an older install left a link to the host's copy, the install's directory replaces it
	mkdirs("c/lower/usr");
	mkdirs("c/lower/usr/share");
	mkdirs("c/lower/usr/share/zoneinfo");
	writeFile("c/lower/usr/share/zoneinfo/file", "lower zones", 0644, 3000);
	mkdirs("c/lower/usr/share/other");
	writeFile("c/lower/usr/share/other/file", "lower other", 0644, 3000);
	mkdirs("c/upper");
	makeOutside("c/outside");

	// a stale copy, a newer one, one whose contents are the user's but whose time matches, and links out
	writeFile("c/upper/newer", "stale", 0600, 1000);
	writeFile("c/upper/older", "kept by the user", 0600, 1600);
	writeFile("c/upper/same", "the user's own", 0600, 2000);
	writeFile("c/upper/setid-same", "the user's own", 0644, 2000);
	// a hard link to a file outside, with the time of the lower file
	writeFile("c/outside/hardlinked", "outside", 0600, 2000);
	if (link(at("c/outside/hardlinked").c_str(), at("c/upper/linked").c_str()) != 0) {
		std::perror("link");
		std::exit(2);
	}
	makeLink("../outside", "c/upper/redirected", 2000);
	mkdirs("c/upper/usr");
	mkdirs("c/upper/usr/share");
	makeLink("../../system-root/usr/share/zoneinfo", "c/upper/usr/share/zoneinfo", 1000);
	// a user's link to somewhere else, even in the same place and older, stays and is not followed
	makeLink("../../../outside", "c/upper/usr/share/other", 1000);
	makeLink("../outside/victim", "c/upper/through-link", 1000);
	mkdirs("c/upper/kind");

	int lower = openDir("c/lower"), upper = openDir("c/upper");
	bool ok = copyTree(lower, upper);
	close(lower);
	close(upper);
	CHECK(ok, "the copy succeeds");

	struct stat st;
	CHECK(readFile("c/upper/dir/file") == "lower file" && modeOf("c/upper/dir/file") == 0640 && lstatOk("c/upper/dir/file", st) && st.st_mtime == 2000,
		"a new file gets the lower contents, mode and time");
	CHECK(modeOf("c/upper/dir") == 0750, "a new directory gets the lower mode");
	CHECK(linkTarget("c/upper/dir/link") == "file", "a new link gets the lower target");
	CHECK(readFile("c/upper/newer") == "lower newer" && lstatOk("c/upper/newer", st) && st.st_mtime == 3000, "an older file is replaced");
	CHECK(readFile("c/upper/older") == "kept by the user" && modeOf("c/upper/older") == 0600, "a newer file is kept");
	CHECK(readFile("c/upper/same") == "the user's own" && modeOf("c/upper/same") == 0755, "a file with the same time gets the lower mode");
	CHECK(modeOf("c/upper/setid") == 02755, "a file copied here keeps the lower set-group-ID bit");
	CHECK(readFile("c/upper/setid-same") == "the user's own" && modeOf("c/upper/setid-same") == 0755,
		"a file not copied here never gets a set-group-ID bit");
	CHECK(readFile("c/outside/hardlinked") == "outside" && lstatOk("c/outside/hardlinked", st) && st.st_nlink == 2 && (st.st_mode & 07777) == 0600,
		"a file with another hard link is left alone");
	CHECK(lstatOk("c/upper/kind", st) && S_ISDIR(st.st_mode), "an entry of another kind is left alone");
	CHECK(linkTarget("c/upper/redirected") == "../outside", "a link where the lower tree has a directory is left alone");
	CHECK(linkTarget("c/upper/through-link") == "../outside/victim", "a link where the lower tree has a file is left alone");
	CHECK(lstatOk("c/upper/usr/share/zoneinfo", st) && S_ISDIR(st.st_mode) && readFile("c/upper/usr/share/zoneinfo/file") == "lower zones",
		"a link to the host's copy that an older install left is replaced by the install's directory, which is then filled");
	CHECK(linkTarget("c/upper/usr/share/other") == "../../../outside", "a user's link where the lower tree has a directory is kept, whatever its time");
	outsideUntouched("c/outside", "copying does not follow links or hard links in the user's tree");
}

static void testCopiedLinks() {
	mkdirs("links");
	mkdirs("links/lower");
	mkdirs("links/lower/sub");
	mkdirs("links/upper");
	writeFile("links/lower/a", "installed", 04755, 2000);
	for (const char* name : {"b", "sub/c", "local"}) {
		CHECK(link(at("links/lower/a").c_str(), at(std::string("links/lower/") + name).c_str()) == 0,
			"prepare installed hard links");
	}
	writeFile("links/upper/local", "mine", 0600, 3000);
	int lower = openDir("links/lower"), upper = openDir("links/upper");
	CHECK(copyTree(lower, upper, false), "copy installed links without owners");
	struct stat a, b, c;
	CHECK(lstatOk("links/upper/a", a) && lstatOk("links/upper/b", b) && lstatOk("links/upper/sub/c", c) &&
		a.st_dev == b.st_dev && a.st_dev == c.st_dev && a.st_ino == b.st_ino && a.st_ino == c.st_ino &&
		a.st_nlink == 3 && (a.st_mode & 07777) == 0755, "new names share one private copy with set-ID stripped");
	writeFile("links/upper/sub/c", "updated", 0644, 4000);
	CHECK(copyTree(lower, upper, false), "repeat the copy with edited links");
	CHECK(readFile("links/upper/a") == "updated" && readFile("links/upper/b") == "updated",
		"changes through a nested name survive and reach the other names");
	CHECK(readFile("links/lower/a") == "installed" && readFile("links/upper/local") == "mine" &&
		modeOf("links/upper/local") == 0600, "neither the lower file nor an existing newer file joins the copy");
	close(lower);
	close(upper);
}

static void testLinkDescriptorLimit() {
	mkdirs("limited");
	mkdirs("limited/lower");
	mkdirs("limited/upper");
	mkdirs("limited/peers");
	// Peers outside the copied subtree leave each tracked group incomplete.
	for (int i = 0; i < 40; ++i) {
		std::string name = std::to_string(i);
		writeFile("limited/lower/" + name, "contents", 0644, 2000);
		if (link(at("limited/lower/" + name).c_str(), at("limited/peers/" + name).c_str()) != 0) std::exit(2);
	}
	int lower = openDir("limited/lower"), upper = openDir("limited/upper");
	pid_t child = fork();
	if (child == 0) {
		const struct rlimit limit = { 32, 32 };
		if (setrlimit(RLIMIT_NOFILE, &limit) != 0) _exit(2);
		_exit(copyTree(lower, upper, false) ? 0 : 1);
	}
	int status = 0;
	CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"incomplete hard-link groups do not exhaust a small descriptor limit");
	bool complete = true;
	for (int i = 0; i < 40; ++i) complete &= readFile("limited/upper/" + std::to_string(i)) == "contents";
	CHECK(complete, "files beyond the link tracking limit are still copied");
	close(lower);
	close(upper);
}

static void testInterruptedCopy() {
	mkdirs("interrupted");
	mkdirs("interrupted/lower");
	mkdirs("interrupted/upper");
	int lower = openDir("interrupted/lower"), upper = openDir("interrupted/upper");
	int probe = openat(upper, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
	if (probe < 0) {
		int error = errno;
		CHECK(error == EOPNOTSUPP, "check unnamed-file support on the destination");
		if (error == EOPNOTSUPP) std::puts("SKIP interrupted publication: O_TMPFILE is unsupported");
		close(upper);
		close(lower);
		return;
	}
	close(probe);
	writeFile("interrupted/lower/data", "complete", 04755, 2000);
	// the ordinary copy and the one that only adds what is missing
	bool (*const copies[])(int, int) = { [](int from, int to) { return copyTree(from, to, false); }, fillTree };
	for (auto copy: copies) {
		// Stop the writer after one byte, before it can clean up a partial copy.
		pid_t child = fork();
		if (child == 0) {
			const struct rlimit limit = { 1, 1 }, noCore = { 0, 0 };
			if (setrlimit(RLIMIT_CORE, &noCore) != 0 || signal(SIGXFSZ, SIG_DFL) == SIG_ERR ||
				setrlimit(RLIMIT_FSIZE, &limit) != 0) _exit(2);
			copy(lower, upper);
			_exit(3);
		}
		int status = 0;
		CHECK(child > 0 && waitpid(child, &status, 0) == child &&
			WIFSIGNALED(status) && WTERMSIG(status) == SIGXFSZ, "interrupt a partial prefix write");
		struct stat st;
		CHECK(fstatat(upper, "data", &st, AT_SYMLINK_NOFOLLOW) == -1 && errno == ENOENT,
			"an interrupted copy leaves no partial installation name");
		CHECK(copy(lower, upper) && readFile("interrupted/upper/data") == "complete" &&
			modeOf("interrupted/upper/data") == 0755 && lstatOk("interrupted/upper/data", st) &&
			st.st_mtime == 2000 && readFile("interrupted/lower/data") == "complete",
			"retry publishes complete contents and metadata with set-ID stripped");
		CHECK(unlinkat(upper, "data", 0) == 0, "remove the copy");
	}
	close(upper);
	close(lower);
}

// An alias of the install gives way to what a later image ships at that path; no other link does.
static void testReplacedAliases() {
	const std::string frameworks = "System/iOSSupport/System/Library/Frameworks";
	const std::string privateFrameworks = "System/iOSSupport/System/Library/PrivateFrameworks";
	const std::string swift = "System/iOSSupport/usr/lib/swift";
	mkdirs("alias");
	for (const std::string root: { "alias/lower", "alias/upper" }) {
		for (const std::string& dir: { frameworks, privateFrameworks, swift, std::string("Elsewhere") }) {
			std::string path = root + "/" + dir;
			for (size_t slash = path.find('/', strlen("alias/")); ; slash = path.find('/', slash + 1)) {
				if (mkdir(at(path.substr(0, slash)).c_str(), 0755) != 0 && errno != EEXIST) {
					std::perror(path.c_str());
					std::exit(2);
				}
				if (slash == std::string::npos) {
					break;
				}
			}
		}
	}
	const std::string lower = "alias/lower/", upper = "alias/upper/";
	const std::string up4 = "../../../../Library/", up5 = "../../../../../usr/lib/swift/";

	// what the image ships now
	for (const std::string& path: { frameworks + "/Twin.framework", frameworks + "/Half.framework", frameworks + "/Theirs.framework",
			privateFrameworks + "/Twin.framework", std::string("Elsewhere/Twin.framework") }) {
		mkdirs(lower + path);
		writeFile(lower + path + "/Twin", "twin", 0755, 3000);
		writeFile(lower + path + "/second", "second", 0644, 3000);
	}
	writeFile(lower + swift + "/libTwin.dylib", "twin library", 0755, 3000);
	writeFile(lower + swift + "/libTheirs.dylib", "twin library", 0755, 3000);
	makeLink((up4 + "Frameworks/Still.framework").c_str(), lower + frameworks + "/Still.framework", 3000);

	// what an older install left, newer than the image to show that the time plays no part
	makeLink((up4 + "Frameworks/Twin.framework").c_str(), upper + frameworks + "/Twin.framework", 4000);
	makeLink((up4 + "PrivateFrameworks/Twin.framework").c_str(), upper + privateFrameworks + "/Twin.framework", 4000);
	makeLink((up5 + "libTwin.dylib").c_str(), upper + swift + "/libTwin.dylib", 4000);
	makeLink((up4 + "Frameworks/Still.framework").c_str(), upper + frameworks + "/Still.framework", 3000);
	// an earlier start removed the link and ended while the directory was being filled
	mkdirs(upper + frameworks + "/Half.framework");
	writeFile(upper + frameworks + "/Half.framework/second", "second", 0644, 3000);
	// the user's: another target, and our target at a path where the install makes no alias
	makeLink((up4 + "Frameworks/Other.framework").c_str(), upper + frameworks + "/Theirs.framework", 1000);
	makeLink("../../../../../usr/lib/other.dylib", upper + swift + "/libTheirs.dylib", 1000);
	makeLink((up4 + "Frameworks/Twin.framework").c_str(), upper + "Elsewhere/Twin.framework", 1000);

	int from = openDir("alias/lower"), to = openDir("alias/upper");
	CHECK(fillTree(from, to) && linkTarget(upper + frameworks + "/Twin.framework") == up4 + "Frameworks/Twin.framework",
		"filling only what is missing replaces no alias");
	CHECK(copyTree(from, to, false), "the update of a copy with older aliases succeeds");
	close(from);
	close(to);

	struct stat st;
	CHECK(lstatOk(upper + frameworks + "/Twin.framework", st) && S_ISDIR(st.st_mode) &&
		readFile(upper + frameworks + "/Twin.framework/Twin") == "twin", "a framework's alias gives way to the image's directory");
	CHECK(lstatOk(upper + privateFrameworks + "/Twin.framework", st) && S_ISDIR(st.st_mode), "a private framework's alias does");
	CHECK(lstatOk(upper + swift + "/libTwin.dylib", st) && S_ISREG(st.st_mode) && readFile(upper + swift + "/libTwin.dylib") == "twin library",
		"a Swift library's alias gives way to the image's file");
	CHECK(linkTarget(upper + frameworks + "/Still.framework") == up4 + "Frameworks/Still.framework", "an alias the image still has stays");
	CHECK(readFile(upper + frameworks + "/Half.framework/Twin") == "twin" &&
		readFile(upper + frameworks + "/Half.framework/second") == "second", "a half filled directory is completed");
	CHECK(linkTarget(upper + frameworks + "/Theirs.framework") == up4 + "Frameworks/Other.framework", "a link with another target stays");
	CHECK(linkTarget(upper + swift + "/libTheirs.dylib") == "../../../../../usr/lib/other.dylib", "so does one in place of a file");
	CHECK(linkTarget(upper + "Elsewhere/Twin.framework") == up4 + "Frameworks/Twin.framework", "the same target at another path stays");
}

// Without root the owners cannot be given; the set-ID bits, which would name the copier, are dropped.
static void testCopyWithoutOwners() {
	mkdirs("n");
	mkdirs("n/lower");
	mkdirs("n/lower/sub", 02755);
	mkdirs("n/lower/readonly");
	mkdirs("n/lower/readonly/nested");
	writeFile("n/lower/readonly/nested/data", "contents", 0444, 2000);
	CHECK(chmod(at("n/lower/readonly/nested").c_str(), 0555) == 0 &&
		chmod(at("n/lower/readonly").c_str(), 0555) == 0, "prepare read-only lower directories");
	writeFile("n/lower/sub/setgid", "setgid", 02755, 2000);
	writeFile("n/lower/setuid", "setuid", 04755, 2000);
	writeFile("n/lower/plain", "plain", 0640, 2000);
	// what the user cannot read is left out instead of failing the whole copy (root reads everything)
	writeFile("n/lower/secret", "secret", 0200, 2000);
	mkdirs("n/lower/closed", 0300);
	mkdirs("n/upper");
	int lower = openDir("n/lower"), upper = openDir("n/upper");
	bool ok = copyTree(lower, upper, false);
	if (geteuid() != 0) {
		writeFile("n/lower/added", "second", 0644, 3000);
		CHECK(copyTree(lower, upper, false), "restart with an unreadable lower directory");
		CHECK(readFile("n/upper/added") == "second", "restart still copies readable siblings");
		CHECK(modeOf("n/upper/closed") == 0300, "restart preserves the closed directory mode");
	}
	chmod(at("n/lower/closed").c_str(), 0755);
	if (geteuid() != 0) {
		CHECK(!copyTree(lower, upper, false), "an unreadable destination still fails for a readable source");
	}
	chmod(at("n/lower/secret").c_str(), 0644);
	close(lower);
	close(upper);
	CHECK(ok, "the copy without owners succeeds");
	CHECK(modeOf("n/upper/plain") == 0640 && readFile("n/upper/plain") == "plain", "an ordinary file keeps its mode");
	CHECK(modeOf("n/upper/setuid") == 0755, "the set-user-ID bit is dropped without owners");
	CHECK(modeOf("n/upper/sub/setgid") == 0755, "the set-group-ID bit is dropped without owners");
	CHECK(modeOf("n/upper/sub") == 0755, "a directory loses the set-group-ID bit too");
	CHECK(readFile("n/upper/readonly/nested/data") == "contents" &&
		modeOf("n/upper/readonly/nested/data") == 0444, "populate nested read-only directories before sealing them");
	CHECK(modeOf("n/upper/readonly") == 0555 && modeOf("n/upper/readonly/nested") == 0555,
		"new read-only directories retain their lower modes");
	for (const char* side : {"n/lower/readonly", "n/upper/readonly"}) {
		chmod(at(side).c_str(), 0700);
		chmod(at(std::string(side) + "/nested").c_str(), 0700);
	}
	if (geteuid() != 0) {
		struct stat st;
		CHECK(!lstatOk("n/upper/secret", st), "a file the user cannot read is not copied");
		CHECK(lstatOk("n/upper/closed", st) && S_ISDIR(st.st_mode) && modeOf("n/upper/closed") == 0300,
			"a directory the user cannot read is created empty with its lower mode");
	}
}

// The user template fills a new home with what it lacks and never replaces or follows anything there.
static void testFill() {
	mkdirs("f");
	mkdirs("f/template");
	mkdirs("f/template/Library", 0750);
	mkdirs("f/template/Library/Preferences");
	writeFile("f/template/Library/Preferences/seed.plist", "template", 0644, 2000);
	writeFile("f/template/.CFUserTextEncoding", "0x0:0:0", 0644, 2000);
	writeFile("f/template/kept", "template kept", 0644, 5000);
	mkdirs("f/template/Documents");
	mkdirs("f/template/Music");
	mkdirs("f/template/Movies");
	mkdirs("f/home");
	mkdirs("f/home/Library");
	writeFile("f/home/kept", "the user's own", 0600, 1000);
	makeOutside("f/outside");
	// the XDG folders are links to the user's own directories; a link is not filled through
	makeLink("../outside", "f/home/Documents", 1000);
	makeLink("../outside/victim", "f/home/Movies", 1000);

	int lower = openDir("f/template"), upper = openDir("f/home");
	bool ok = fillTree(lower, upper);
	close(lower);
	close(upper);
	struct stat st;
	CHECK(ok, "filling from the template succeeds");
	CHECK(readFile("f/home/Library/Preferences/seed.plist") == "template", "a file the home lacks is copied into a directory it has");
	CHECK(lstatOk("f/home/Library/Preferences", st) && S_ISDIR(st.st_mode), "a directory the home lacks is created");
	CHECK(readFile("f/home/.CFUserTextEncoding") == "0x0:0:0", "a hidden file is copied");
	CHECK(readFile("f/home/kept") == "the user's own" && modeOf("f/home/kept") == 0600, "an existing file is kept even when the template's is newer");
	CHECK(lstatOk("f/home/Music", st) && S_ISDIR(st.st_mode), "a missing directory the template has is created");
	CHECK(linkTarget("f/home/Documents") == "../outside" && linkTarget("f/home/Movies") == "../outside/victim", "links in the home are not replaced");
	outsideUntouched("f/outside", "filling does not follow links in the home");

	lower = openDir("f/template");
	upper = openDir("f/home");
	writeFile("f/home/Library/Preferences/seed.plist", "edited", 0644, 9000);
	CHECK(fillTree(lower, upper) && readFile("f/home/Library/Preferences/seed.plist") == "edited", "a second fill leaves the user's changes alone");
	close(lower);
	close(upper);
}

static void testUserDirs() {
	const char* config =
		"# This file is written by xdg-user-dirs-update\n"
		"XDG_DESKTOP_DIR=\"$HOME/Desktop\"\n"
		"XDG_DOWNLOAD_DIR=\"$HOME/Stažené\"\n"
		"  XDG_MUSIC_DIR=\"/data/music\"  \n"
		"XDG_PICTURES_DIR=\"$HOME\"\n"
		"XDG_VIDEOS_DIR=\"$HOME/a \\\"b\\\" \\$c \\\\d\"\n"
		"XDG_DOCUMENTS_DIR=\"$HOMEWORK/x\"\n"
		"XDG_PUBLICSHARE_DIR=\"relative/path\"\n"
		"XDG_TEMPLATES_DIR=\"$HOME/one\"\n"
		"XDG_TEMPLATES_DIR=\"$HOME/two\"\n"
		"XDG_TEMPLATES_DIR=$(touch /tmp/x)\n"
		"#XDG_CACHE_DIR=\"/commented\"\n"
		"XDG_UNCLOSED_DIR=\"$HOME/x\n"
		"XDG_TRAILING_DIR=\"$HOME/x\"; touch /tmp/x\n";
	std::string dir;

	CHECK(findUserDir(config, "DESKTOP", "/home/u", dir) && dir == "/home/u/Desktop", "$HOME is expanded");
	CHECK(findUserDir(config, "DOWNLOAD", "/home/u", dir) && dir == "/home/u/Stažené", "non-ASCII names are kept");
	CHECK(findUserDir(config, "MUSIC", "/home/u", dir) && dir == "/data/music", "an absolute path and surrounding blanks are accepted");
	CHECK(findUserDir(config, "PICTURES", "/home/u", dir) && dir == "/home/u", "$HOME alone is the home directory");
	CHECK(findUserDir(config, "VIDEOS", "/home/u", dir) && dir == "/home/u/a \"b\" $c \\d", "escapes inside the quotes are undone");
	CHECK(!findUserDir(config, "DOCUMENTS", "/home/u", dir), "$HOMEWORK is not $HOME");
	CHECK(!findUserDir(config, "PUBLICSHARE", "/home/u", dir), "a relative path is ignored");
	CHECK(findUserDir(config, "TEMPLATES", "/home/u", dir) && dir == "/home/u/two", "the last valid line wins; an unquoted value is ignored");
	CHECK(!findUserDir(config, "CACHE", "/home/u", dir), "comments are ignored");
	CHECK(!findUserDir(config, "UNCLOSED", "/home/u", dir), "an unclosed quote is ignored");
	CHECK(!findUserDir(config, "TRAILING", "/home/u", dir), "anything after the closing quote makes the line invalid");
	CHECK(!findUserDir(config, "DESK", "/home/u", dir), "a name must match in full");
	CHECK(!findUserDir("", "DESKTOP", "/home/u", dir), "an empty file sets nothing");
	CHECK(findUserDir("XDG_DESKTOP_DIR=\"/d\"", "DESKTOP", "/home/u", dir) && dir == "/d", "a last line without a newline counts");

	// what xdg-user-dir prints, and so what gets linked
	CHECK(userDirOrDefault("", "DOWNLOAD", "/home/u") == "/home/u", "no file: a directory falls back to $HOME");
	CHECK(userDirOrDefault("", "DESKTOP", "/home/u") == "/home/u/Desktop", "no file: the desktop falls back to $HOME/Desktop");
	CHECK(userDirOrDefault(config, "DOCUMENTS", "/home/u") == "/home/u", "an invalid entry falls back to $HOME");
	CHECK(userDirOrDefault("XDG_MUSIC_DIR=\"/m\"\n", "VIDEOS", "/home/u") == "/home/u", "a missing entry falls back to $HOME");
	CHECK(userDirOrDefault("XDG_MUSIC_DIR=\"/m\"\n", "DESKTOP", "/home/u") == "/home/u/Desktop", "a missing desktop entry falls back to $HOME/Desktop");
	CHECK(userDirOrDefault(config, "MUSIC", "/home/u") == "/data/music", "a set entry is used");
	CHECK(userDirOrDefault(config, "PICTURES", "/home/u") == "/home/u", "an entry equal to $HOME is still linked to $HOME");
	CHECK(userDirOrDefault("", "MUSIC", "") == "", "with an empty HOME nothing is printed, so nothing is linked");
}

int main(int argc, char** argv) {
	if (argc < 2) {
		std::fprintf(stderr, "usage: %s <private directory>\n", argv[0]);
		return 2;
	}

	base = argv[1];
	umask(022);

	testOptionPaths();
	testSplitPath();
	testDirChecks();
	testMirror();
	testMirrorUnwritableDirectory();
	testMirrorEditedFiles();
	testShowImageDirectories();
	testCopy();
	testCopyWithoutOwners();
	testReplacedAliases();
	testCopiedLinks();
	testLinkDescriptorLimit();
	testInterruptedCopy();
	testFill();
	testUserDirs();

	std::printf("%s\n", fails ? "FAILED" : "all passed");
	return fails ? 1 : 0;
}
