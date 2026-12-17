// The optional bubblewrap sandbox (src/bwrap-sandbox.cpp, compiled unchanged), and the run mode a
// sandbox child is classified as (src/run-mode.cpp, also compiled unchanged). Run as an ordinary user:
// the sandbox itself is only entered by the real server, never here.
//
// The argument is a new private directory to work in.
#include <darlingserver/bwrap-sandbox.hpp>
#include <darlingserver/run-mode.hpp>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

using namespace DarlingServer::BwrapSandbox;

static int fails;
#define CHECK(c, what) do { bool ok_ = (c); std::printf("%s %s\n", ok_ ? "PASS" : "FAIL", what); if (!ok_) fails++; } while (0)

static void testRequested() {
	// Both settings enable it, and only together: DARLING_BWRAP on its own does nothing.
	CHECK(requested("1", true), "DARLING_BWRAP=1 with the rootless mode asks for the sandbox");
	CHECK(requested("true", true), "a value starting with 't' asks for it");
	CHECK(requested("True", true), "a value starting with 'T' asks for it");
	CHECK(!requested("1", false), "DARLING_BWRAP=1 without the rootless mode does not");
	CHECK(!requested("0", true), "DARLING_BWRAP=0 does not");
	CHECK(!requested("", true), "an empty DARLING_BWRAP does not");
	CHECK(!requested(nullptr, true), "an unset DARLING_BWRAP does not");
}

static void testMarker() {
	// The marker is what tells the child it is inside the sandbox.
	unsetenv(MarkerName);
	CHECK(!markerSet(), "no marker without the variable");
	setenv(MarkerName, "1", 1);
	CHECK(markerSet(), "the marker is read from the environment the server set");
	unsetenv(MarkerName);
}

// Runs the checks that only hold inside the user namespace the launcher's rootless mode makes, in a
// child that makes one: there, a host file owned by root appears as an id that is not mapped (65534),
// while a file of the user's own appears as id 0, the id the process runs as. Returns 0 when both
// hold, 77 when this host does not allow a user namespace here, 1 when a check failed.
static int checkInRootlessNamespace(const std::string& mine) {
	// Read the ids before the child changes them: inside the namespace, and before its map is written,
	// they are not the user's any more.
	uid_t uid = getuid();
	gid_t gid = getgid();
	pid_t pid = fork();
	int status = 0;

	if (pid < 0) {
		return 77;
	}

	if (pid == 0) {
		char map[64];
		int fd;

		if (unshare(CLONE_NEWUSER) != 0) {
			_exit(77);
		}
		fd = open("/proc/self/setgroups", O_WRONLY);
		if (fd >= 0) {
			(void) write(fd, "deny", 4);
			close(fd);
		}

		// this user mapped to id 0 and nothing else, as the launcher's rootless child does
		snprintf(map, sizeof(map), "0 %u 1\n", (unsigned) uid);
		fd = open("/proc/self/uid_map", O_WRONLY);
		if (fd < 0 || write(fd, map, strlen(map)) != (ssize_t) strlen(map)) {
			std::fprintf(stderr, "SKIP cannot write this user's uid map: %s\n", strerror(errno));
			_exit(77);
		}
		close(fd);
		snprintf(map, sizeof(map), "0 %u 1\n", (unsigned) gid);
		fd = open("/proc/self/gid_map", O_WRONLY);
		if (fd < 0 || write(fd, map, strlen(map)) != (ssize_t) strlen(map)) {
			std::fprintf(stderr, "SKIP cannot write this user's gid map: %s\n", strerror(errno));
			_exit(77);
		}
		close(fd);

		// The host's own bubblewrap is found even though its owner is not mapped here.
		if (access("/usr/bin/bwrap", X_OK) == 0 && findBubblewrap("/usr/bin") != "/usr/bin/bwrap") {
			_exit(1);
		}
		// A bwrap of the user's own is not: here it is owned by the id we run as.
		if (!findBubblewrap(mine.c_str()).empty()) {
			_exit(1);
		}

		_exit(0);
	}

	if (waitpid(pid, &status, 0) != pid) {
		return 77;
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

static void testFindBubblewrap(const char* temp) {
	std::string mine = std::string(temp) + "/mine";
	std::string mineBwrap = mine + "/bwrap";
	FILE* file;

	CHECK(findBubblewrap("/definitely/not/a/directory") == "", "a directory with no bwrap yields nothing");
	CHECK(findBubblewrap(nullptr) == "", "no PATH at all yields nothing");
	CHECK(findBubblewrap("") == "", "an empty PATH yields nothing");
	CHECK(findBubblewrap(":relative:/usr/bin") != "" || getenv("BWRAP_MAY_BE_MISSING") != nullptr,
		"a relative component is skipped, the absolute one is used");

	// A bwrap of the user's own is not one this server runs.
	CHECK(mkdir(mine.c_str(), 0755) == 0, "a directory of our own");
	file = fopen(mineBwrap.c_str(), "w");
	CHECK(file != nullptr, "a bwrap of our own");
	if (file != nullptr) {
		fputs("#!/bin/sh\n", file);
		fclose(file);
	}
	CHECK(chmod(mineBwrap.c_str(), 0755) == 0, "made executable");
	CHECK(findBubblewrap(mine.c_str()) == "", "a user's own bwrap is not used");

	// Root-owned, but not executable: /etc/passwd stands in for that (root owns it, mode 0644).
	CHECK(findBubblewrap("/etc") == "", "a root-owned file that is not executable is not used");

	// The real one, when this host has it: it is root's, and executable.
	if (access("/usr/bin/bwrap", X_OK) == 0) {
		CHECK(findBubblewrap("/usr/bin") == "/usr/bin/bwrap", "the host's bwrap is found");
		CHECK(findBubblewrap("/nonexistent:/usr/bin") == "/usr/bin/bwrap", "the first directory with one wins");
	} else {
		CHECK(findBubblewrap("/usr/bin") == "", "without a bwrap installed there is none to find");
	}

	// A directory anyone can write to is not searched, so a program put there by another user is not
	// run. (/tmp holds no bwrap, so this only says the search ends there.)
	CHECK(findBubblewrap("/tmp") == "", "a directory group or others can write is not searched");

	// The case the rootless mode is in, and the one that has to work: in that namespace the host's
	// bubblewrap is not owned by the id we run as, and the user's own program is.
	{
		int result = checkInRootlessNamespace(mine);

		if (result == 77) {
			std::printf("SKIP this host does not allow a user namespace here\n");
		} else {
			CHECK(result == 0, "in the rootless namespace the host's bwrap is found and the user's own is refused");
		}
	}
}

static void testWorkDirectory(const char* temp) {
	std::string prefix = std::string(temp) + "/work-prefix";
	std::string outer = prefix + ".workdir";
	std::string work = outer + "/private";
	struct stat st;

	CHECK(workDirectoryPath(prefix) == work, "the work directory is next to the prefix");
	CHECK(workDirectoryPath(prefix + "/") == work, "a trailing slash on the prefix is ignored");
	CHECK(workDirectoryPath("/a") == "/a.workdir/private", "a prefix in / works");

	// The launcher normally makes these; the server makes them when it has to, closed to everyone else.
	CHECK(ensureWorkDirectory(prefix), "the work directory is made when it is missing");
	CHECK(stat(work.c_str(), &st) == 0 && S_ISDIR(st.st_mode), "it is a directory");
	CHECK((st.st_mode & (S_IRWXG | S_IRWXO)) == 0, "nobody but its owner may use it");
	CHECK(st.st_uid == geteuid(), "its owner is the user");
	CHECK(ensureWorkDirectory(prefix), "making it again is not an error");

	// A work directory others can write to is not one to hand the kernel.
	CHECK(chmod(work.c_str(), 0755) == 0, "made it too open");
	CHECK(!ensureWorkDirectory(prefix), "a work directory group or others can write is refused");
	CHECK(chmod(work.c_str(), 0700) == 0, "made it private again");

	// A file where the work directory should be is refused, not replaced.
	CHECK(rmdir(work.c_str()) == 0, "removed the work directory");
	FILE* file = fopen(work.c_str(), "w");
	CHECK(file != nullptr, "a file in its place");
	if (file != nullptr) {
		fclose(file);
	}
	CHECK(!ensureWorkDirectory(prefix), "a file where the work directory should be is refused");
	CHECK(unlink(work.c_str()) == 0, "removed the file");
	CHECK(ensureWorkDirectory(prefix), "and the work directory can be made again");
}

static void testCommandLine() {
	const char* argv[] = { "/opt/darling/bin/darlingserver", "/home/user/my prefix", "1000", "1000", "7", "0", nullptr };
	std::vector<std::string> command = commandLine("/usr/bin/bwrap", "/home/user/my prefix",
		"/home/user/my prefix.workdir/private", "/opt/darling/libexec/darling", 6, (char**) argv);
	std::vector<std::string> expected = {
		"/usr/bin/bwrap",
		"--unshare-user", "--uid", "0", "--gid", "0",
		"--cap-add", "CAP_SYS_ADMIN",
		"--bind", "/", "/",
		"--dev-bind", "/dev", "/dev",
		"--overlay-src", "/opt/darling/libexec/darling",
		"--overlay", "/home/user/my prefix", "/home/user/my prefix.workdir/private", "/home/user/my prefix",
		"--",
		"/opt/darling/bin/darlingserver", "/home/user/my prefix", "1000", "1000", "7", "0",
	};

	CHECK(command == expected, "the sandbox's command line is the one expected");
	// The prefix is one argument, so a path with spaces (or a comma, or a colon) needs no escaping.
	CHECK(command[19] == "/home/user/my prefix", "the prefix is passed as a single argument");
	// The host's /dev has to be mounted with --dev-bind: --bind would mount it with MS_NODEV, and then
	// nothing could open /dev/null (which the real run of this command line showed).
	{
		bool devBind = false, plainDevBind = false;
		for (size_t i = 0; i + 2 < command.size(); ++i) {
			if (command[i] == "--dev-bind" && command[i + 1] == "/dev" && command[i + 2] == "/dev") {
				devBind = true;
			}
			if (command[i] == "--bind" && command[i + 1] == "/dev") {
				plainDevBind = true;
			}
		}
		CHECK(devBind, "the host's /dev is mounted allowing device access");
		CHECK(!plainDevBind, "and not with a plain bind, which would forbid opening the devices");
	}
	// No --unshare-pid and no --proc: /proc has to stay the one this server has (see the header).
	bool hasPid = false, hasProc = false, hasDie = false;
	for (const std::string& part: command) {
		hasPid = hasPid || part == "--unshare-pid";
		hasProc = hasProc || part == "--proc";
		hasDie = hasDie || part == "--die-with-parent";
	}
	CHECK(!hasPid && !hasProc, "the sandbox does not unshare the PID namespace or mount a new /proc");
	CHECK(!hasDie, "the container is not killed with the process that started it");
	// The command after -- is this server, unchanged.
	CHECK(command[command.size() - 1] == "0", "the server's own arguments are passed through");
}

static void testRunModeClassification() {
	using namespace DarlingServer::RunMode;

	// The facts of a server the launcher started in the rootless mode: the launcher's namespace maps
	// the user to one id, and the parent is in another namespace.
	Facts launcherFacts{};
	launcherFacts.parent = ParentNamespace::Other;
	launcherFacts.launcherUserOnly = true;
	launcherFacts.rootId = true;
	launcherFacts.capabilities = true;
	CHECK(classify(launcherFacts) == Mode::Rootless, "a server the launcher started rootless is Rootless");

	// The same server, started by bubblewrap: its namespace maps one id, id 0 of the launcher's.
	Facts sandboxFacts{};
	sandboxFacts.parent = ParentNamespace::Other;
	sandboxFacts.sandboxNamespace = true;
	sandboxFacts.rootId = true;
	sandboxFacts.capabilities = true;
	CHECK(classify(sandboxFacts) == Mode::Rootless, "a sandbox's child is Rootless too");

	// Without that fact it would be Root, which is why the fact exists.
	Facts withoutFact = sandboxFacts;
	withoutFact.sandboxNamespace = false;
	CHECK(classify(withoutFact) == Mode::Root, "the same facts without it are Root");

	// Nothing else changes: the launcher's own namespace still decides by privilege, and a namespace
	// that maps more than the user is still Root.
	Facts same{};
	same.parent = ParentNamespace::Same;
	same.rootId = true;
	CHECK(classify(same) == Mode::Root, "the launcher's own namespace with root ids is Root");
	same.rootId = false;
	same.capabilities = false;
	CHECK(classify(same) == Mode::NonRoot, "the launcher's own namespace without privileges is NonRoot");
	Facts other{};
	other.parent = ParentNamespace::Other;
	other.rootId = true;
	CHECK(classify(other) == Mode::Root, "another namespace that maps more than the user is Root");

	// The maps a sandbox's namespace has, and the ones it does not.
	CHECK(isSingleIdMap("0 0 1", 0), "the sandbox's map is one id, id 0 of the namespace it was made in");
	CHECK(!isSingleIdMap("0 1000 1", 0), "the launcher's map is not the sandbox's");
	CHECK(isSingleIdMap("0 1000 1", 1000), "the launcher's map is one id of the user");
	CHECK(!isSingleIdMap("0 0 4294967295", 0), "the initial namespace's map is not a single id");
	CHECK(!isSingleIdMap("", 0), "an empty map is not one either");
}

int main(int argc, char** argv) {
	const char* temp = (argc > 1) ? argv[1] : nullptr;

	if (temp == nullptr) {
		std::fprintf(stderr, "usage: %s <temp-dir>\n", argv[0]);
		return 2;
	}

	testRequested();
	testMarker();
	testFindBubblewrap(temp);
	testWorkDirectory(temp);
	testCommandLine();
	testRunModeClassification();

	if (fails == 0) {
		std::printf("all passed\n");
	}
	return fails != 0;
}
