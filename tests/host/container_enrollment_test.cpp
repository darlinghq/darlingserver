/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/code-signing.hpp>
#include <darlingserver/container-enrollment.hpp>
#include <darlingserver/container-startup.hpp>
#include <darlingserver/container-first-checkin.hpp>
#include <darlingserver/container-bootstrap-child.hpp>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace DarlingServer;

static void check(bool passed, const char* message) {
	if (!passed) {
		std::cerr << "FAIL " << message << '\n';
		std::exit(1);
	}
	std::cout << "PASS " << message << '\n';
}

static void write(const fs::path& path, const std::string& value) {
	std::ofstream out(path);
	out << value;
	out.close();
	check(static_cast<bool>(out), "create owned record");
}

static std::string hexHash(const uint8_t* bytes) {
	std::ostringstream out;
	out << std::hex << std::setfill('0');
	for (size_t i = 0; i < DSERVER_CS_CDHASH_LEN; ++i) {
		out << std::setw(2) << static_cast<unsigned>(bytes[i]);
	}
	return out.str();
}

static std::string record(const std::string& hash, unsigned uid = 61010, unsigned gid = 61011,
		const std::string& executable = "Contents/MacOS/Owned") {
	return "version=1\nuid=" + std::to_string(uid) + "\ngid=" + std::to_string(gid)
		+ "\nguest_uid=501\nslice_offset=0\ncdhash=" + hash + "\nexecutable=" + executable + "\n";
}

static void reject(const fs::path& root, const std::string& identifier, const char* expected) {
	std::string error;
	auto result = ContainerEnrollment::read(root, identifier, error);
	if (result || error != expected) {
		std::cerr << "instead got: " << error << '\n';
	}
	check(!result && error == expected, expected);
}

static void checkLaunchImage(const CodeSigning::Image& signature, int authorized, const char* replacement) {
	using namespace ContainerEnrollment;
	Record identity{signature.state.identifier, 61010, 61011, 501, 0, {}, Descriptor(), Descriptor(), Descriptor()};
	std::copy_n(signature.state.cdhash, identity.cdhash.size(), identity.cdhash.begin());
	std::string error;
	std::vector<uint8_t> rule;
	check(!verifyStartupExecutable(identity, authorized, rule, error) && rule.empty(),
		"reject an unsealed input when constructing the launch requirement");
	auto snapshot = sealStartupExecutable(authorized, error);
	check(snapshot && write(snapshot.get(), "x", 1) == -1 && errno == EPERM, "capture immutable executable bytes");
	check(verifyStartupExecutable(identity, snapshot.get(), rule, error) && !rule.empty(),
		"accept exact enrolled identifier and CDHash in the existing launch verifier");
	auto originalRule = rule;
	identity.identifier += ".different";
	check(!verifyStartupExecutable(identity, snapshot.get(), rule, error) && rule.empty(),
		"reject a different signing identifier despite identical bytes");
	identity.identifier = signature.state.identifier;
	Descriptor alternate(open(replacement, O_RDONLY | O_CLOEXEC));
	auto alternateSnapshot = sealStartupExecutable(alternate.get(), error);
	check(alternateSnapshot && !verifyStartupExecutable(identity, alternateSnapshot.get(), rule, error) && rule.empty(),
		"deny a sealed different signature with the same signing identifier");
	check(verifyStartupExecutable(identity, snapshot.get(), rule, error) && rule == originalRule,
		"protect the original executable snapshot independently of reject paths");
}

struct ParkedChild {
	const char* guestRoot;
	int supervisor;
	int worker;
	uid_t uid;
	gid_t gid;
};

static int parkBootstrap(void* pointer) {
	auto& child = *static_cast<ParkedChild*>(pointer);
	close(child.supervisor);
	char start = 0;
	if (read(child.worker, &start, 1) != 1 || start != 'b' || chroot(child.guestRoot) != 0
			|| chdir("/") != 0 || setgroups(0, nullptr) != 0 || setresgid(child.gid, child.gid, child.gid) != 0
			|| setresuid(child.uid, child.uid, child.uid) != 0 || prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) {
		return 1;
	}
	char ready = 'r';
	if (write(child.worker, &ready, 1) != 1 || read(child.worker, &start, 1) != 1) {
		return 1;
	}
	return start == 'q' ? 0 : 1;
}

static void checkFirstCheckin(const fs::path& guestRoot, ContainerEnrollment::StartupImage& receipt) {
	using namespace ContainerEnrollment;
	int sockets[2];
	int on = 1;
	timeval limit{5, 0};
	check(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sockets) == 0
		&& setsockopt(sockets[0], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0
		&& setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0,
		"open kernel credential socket");
	Descriptor server(sockets[0]), worker(sockets[1]);
	Descriptor root(open(guestRoot.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	ParkedChild child{guestRoot.c_str(), server.get(), worker.get(), receipt.hostUid(), receipt.hostGid()};
	std::vector<char> stack(1024 * 1024);
	pid_t pid = clone(parkBootstrap, stack.data() + stack.size(), CLONE_NEWPID | SIGCHLD, &child);
	check(pid > 0, "park the exact supervisor child in a new PID namespace");
	worker = Descriptor();

	// The production loader selects the architecture before release. This
	// kernel-credential fixture exchanges a single byte and runs no Mach-O.
	constexpr uint32_t architecture = 2;
	std::string error;
	check(!FirstCheckin::arm(std::move(receipt), pid, architecture, root.get(), error),
		"reject a parked child still inheriting the host kernel root");
	check(write(server.get(), "b", 1) == 1, "allow the worker to enter its restricted root");

	char payload;
	iovec iov{&payload, sizeof(payload)};
	alignas(cmsghdr) char control[CMSG_SPACE(sizeof(ucred))] = {};
	msghdr packet = {};
	packet.msg_iov = &iov;
	packet.msg_iovlen = 1;
	packet.msg_control = control;
	packet.msg_controllen = sizeof(control);
	check(recvmsg(server.get(), &packet, 0) == 1 && payload == 'r', "receive bootstrap ready from the switched child");
	auto* message = CMSG_FIRSTHDR(&packet);
	check(message && message->cmsg_level == SOL_SOCKET && message->cmsg_type == SCM_CREDENTIALS
		&& message->cmsg_len == CMSG_LEN(sizeof(ucred)), "authenticate exact Linux socket credentials");
	ucred actual;
	std::memcpy(&actual, CMSG_DATA(message), sizeof(actual));
	check(actual.pid == pid && actual.uid == receipt.hostUid() && actual.gid == receipt.hostGid(),
		"live bootstrap credentials match its distinct assigned ownership");

	fs::create_directories(guestRoot / "Volumes" / "SystemRoot");
	check(!FirstCheckin::arm(std::move(receipt), pid, architecture, root.get(), error), "reject an inherited SystemRoot entry");
	fs::remove_all(guestRoot / "Volumes");
	fs::create_directories(guestRoot / "usr" / "libexec");
	std::ofstream(guestRoot / "usr" / "libexec" / "shellspawn") << "test marker";
	check(!FirstCheckin::arm(std::move(receipt), pid, architecture, root.get(), error), "reject inherited unrestricted shellspawn");
	fs::remove_all(guestRoot / "usr");

	struct stat approved;
	check(fstat(receipt.executable(), &approved) == 0, "capture supervisor's exact sealed descriptor");
	auto requirement = receipt.launchRequirement();
	const auto identifier = receipt.identifier();
	const auto guestUid = receipt.guestUid();
	auto gate = FirstCheckin::arm(std::move(receipt), pid, architecture, root.get(), error);
	check(gate != nullptr, "arm one live child inside the actual enrolled guest root");
	check(!gate->accepts(actual.pid, actual.uid, actual.gid, false, 1, 1, architecture),
		"reject ordinary or descriptor-bearing check-in before binding");
	check(!gate->accepts(getpid(), actual.uid, actual.gid, true, 1, 1, architecture)
		&& !gate->accepts(actual.pid, actual.uid, actual.gid, true, 1, 2, architecture)
		&& !gate->accepts(actual.pid, actual.uid, actual.gid, true, 1, 1, architecture + 1),
		"reject substituted kernel PID, guest main thread or loader architecture");
	check(gate->accepts(actual.pid, actual.uid, actual.gid, true, 1, 1, architecture),
		"accept the credentialed first main-thread check-in");
	uid_t receivedUid = 0;
	check(gate->lookupData(actual.pid, 17, identifier, receivedUid) == -EPERM && receivedUid == 0,
		"deny data lookup before installing the sealed executable binding");
	unsigned installs = 0;
	auto install = [&](const StartupImage& initial) {
		++installs;
		struct stat fixed;
		return fstat(initial.executable(), &fixed) == 0
			&& approved.st_dev == fixed.st_dev && approved.st_ino == fixed.st_ino
			&& initial.launchRequirement() == requirement;
	};
	check(gate->bind(actual.pid, 17, install) && gate->bind(actual.pid, 17, install) && installs == 1,
		"bind only once to the fixed, sealed supervised executable descriptor");
	check(gate->acceptsProcess(actual.pid, 17) && !gate->acceptsProcess(actual.pid, 18)
		&& !gate->bind(actual.pid, 18, install) && installs == 1,
		"refuse a replacement process registry identity for the same kernel peer");
	check(gate->lookupData(getpid(), 17, identifier, receivedUid) == -EPERM && receivedUid == 0,
		"deny lookup from a substituted Linux peer");
	check(gate->lookupData(actual.pid, 18, identifier, receivedUid) == -EPERM && receivedUid == 0,
		"deny lookup from a substituted registered process");
	check(gate->lookupData(actual.pid, 17, "org.darling.other", receivedUid) == -ENOENT && receivedUid == 0,
		"deny mismatched identifier without supplying an owner");
	check(gate->lookupData(actual.pid, 17, identifier, receivedUid) == 0 && receivedUid == guestUid,
		"return the canonical guest owner from the unchanged, live private Data mount");
	check(write(server.get(), "q", 1) == 1, "release the owned test worker");
	int status;
	check(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"wait for the owned test worker");
	check(!gate->accepts(actual.pid, actual.uid, actual.gid, true, 1, 1, architecture),
		"refuse stale identity after the pidfd reports exit");
	receivedUid = 0;
	check(gate->lookupData(actual.pid, 17, identifier, receivedUid) == -EPERM && receivedUid == 0,
		"deny lookup after the pidfd reports exit");
}

static void checkStartupMount(const fs::path& root, const std::string& identifier) {
	using namespace ContainerEnrollment;
	auto guestRoot = root / "startup";
	auto anchor = guestRoot / "private/var/db/darling/container-data";
	fs::create_directories(anchor / "Data");
	check(chmod((anchor / "Data").c_str(), 0700) == 0, "protect startup mount placeholder");
	pid_t child = fork();
	check(child >= 0, "fork dedicated startup supervisor fixture");
	if (child == 0) {
		std::string error;
		auto enrollment = read(root, identifier, error);
		check(enrollment.has_value(), "read root enrollment in startup worker");
		auto startup = Startup::prepare(std::move(*enrollment), error);
		if (!startup) {
			std::cerr << error << '\n';
		}
		check(startup.has_value(), "seal exact launch image and enter private mount namespace");
		Descriptor anchorFd(open(anchor.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
		auto receipt = startup->complete(anchorFd.get(), error);
		if (!receipt) {
			std::cerr << error << '\n';
		}
		check(receipt && receipt->executable() >= 0 && receipt->data() >= 0 && receipt->hostUid() == 61010 && receipt->guestUid() == 501,
			"produce verified startup receipt only after the actual Data mount");
		CodeSigning::Image exact;
		check(CodeSigning::verifyLaunchImage(receipt->executable(), receipt->sliceOffset(),
			{receipt->launchRequirement().data(), receipt->launchRequirement().size()}, {}, exact) == 0,
			"the receipt retains the exact executable and real process launch requirement");
		check(!startup->complete(anchorFd.get(), error), "consume startup receipt only once");
		checkFirstCheckin(guestRoot, *receipt);
		std::cout.flush();
		_exit(0);
	}
	int status;
	check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"isolated startup supervisor test completed");
	struct stat placeholder;
	check(stat((anchor / "Data").c_str(), &placeholder) == 0 && placeholder.st_uid == 0,
		"private startup mount did not propagate to the supervisor");
}

static void checkBootstrapWorker(const fs::path& root, const std::string& identifier, const char* fixture) {
	using namespace ContainerEnrollment;
	auto guest = root / "boot-runtime";
	auto anchor = guest / "private/var/db/darling/container-data";
	auto app = guest / "Applications/Enrolled.app";
	auto loader = guest / "usr/libexec/darling/mldr";
	auto marker = root / "data" / identifier / "marker";
	fs::create_directories(anchor / "Data");
	fs::create_directories(app);
	fs::create_directories(loader.parent_path());
	fs::create_directories(guest / "proc");
	check(chmod((anchor / "Data").c_str(), 0700) == 0, "protect owned bootstrap Data placeholder");
	fs::copy_file(fixture, loader);
	check(chmod(loader.c_str(), 0755) == 0, "install the owned bootstrap ELF fixture");
	write(marker, "owned-data");
	check(chown(marker.c_str(), 61010, 61011) == 0 && chmod(marker.c_str(), 0600) == 0,
		"put a real marker in the enrolled Data");
	pid_t child = fork();
	check(child >= 0, "fork the administrator bootstrap supervisor fixture");
	if (child == 0) {
		std::string error;
		auto enrollment = read(root, identifier, error);
		check(enrollment.has_value(), "read the bootstrap enrollment");
		auto start = Startup::prepare(std::move(*enrollment), error);
		check(start.has_value(), "prepare the sealed bootstrap image");
		Descriptor anchorFd(open(anchor.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
		auto receipt = start->complete(anchorFd.get(), error);
		check(receipt.has_value(), "attach private Data before real loader handoff");
		Descriptor guestFd(open(guest.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
		check(!BootstrapChild::park(*receipt, guestFd.get(), error), "reject an unrelated bundled application inode");
		auto bundle = root / "apps" / (identifier + ".app");
		check(mount(bundle.c_str(), app.c_str(), nullptr, MS_BIND, nullptr) == 0,
			"put the approved bundle in the fixture runtime");
		auto bootstrap = BootstrapChild::park(*receipt, guestFd.get(), error);
		if (!bootstrap) {
			std::cerr << error << '\n';
		}
		check(bootstrap.has_value(), "park the restricted real bootstrap child");
		auto gate = FirstCheckin::arm(std::move(*receipt), bootstrap->pid(), 2, guestFd.get(), error);
		check(gate != nullptr, "arm bootstrap child before its ELF exec");
		check(bootstrap->release(*gate, error), "release only the armed restricted bootstrap");
		int status;
		check(waitpid(bootstrap->pid(), &status, 0) == bootstrap->pid() && WIFEXITED(status) && WEXITSTATUS(status) == 37,
			"ELF bootstrap observed only the fixed verified fd, protected Data, and scoped procfs");
		std::cout.flush();
		_exit(0);
	}
	int status;
	check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
		"administrator bootstrap supervisor completed");
}

int main(int argc, char** argv) {
	if (argc != 4 && argc != 5) {
		std::cerr << "usage: container-enrollment-test ROOT SIGNED-OWNER SIGNED-ALTERNATE [single-mapped-uid|OWNED-LOADER-FIXTURE]\n";
		return 2;
	}
	fs::path root(argv[1]);
	umask(0022);
	ContainerEnrollment::Descriptor source(open(argv[2], O_RDONLY | O_CLOEXEC));
	auto owner = CodeSigning::verifyImage(source.get(), 0, CodeSigning::Checks::Enforce, {});
	check(owner.state.status == dserver_cs_status_valid, "verify signed source image with real checker");
	std::string identifier(owner.state.identifier);
	std::string hash = hexHash(owner.state.cdhash);
	checkLaunchImage(owner, source.get(), argv[3]);

	if (getuid() != 0) {
		reject(root, identifier, "enrollment requires the host administrator and a valid record name");
		return 0;
	}

	bool restricted = argc == 5 && std::string_view(argv[4]) == "single-mapped-uid";
	if (restricted) {
		// In the local one-UID namespace the outer / belongs to an unmapped
		// UID. Enter the owned fixture root so its ancestry can be tested.
		fs::copy_file(argv[2], root / "owner");
		fs::copy_file(argv[3], root / "alternate");
		check(chmod(root.c_str(), 0755) == 0, "protect owned fixture namespace root");
		check(chroot(root.c_str()) == 0 && chdir("/") == 0, "enter owned fixture namespace root");
		argv[2] = const_cast<char*>("/owner");
		argv[3] = const_cast<char*>("/alternate");
		root = "/registry";
		fs::create_directory(root);
		fs::create_directory("/etc");
		write("/etc/passwd", "fixture:x:1:1:Test fixture:/:/bin/false\n");
		write("/etc/group", "fixture:x:1:\n");
	}

	fs::path records = root / "records";
	fs::path registration = records / identifier;
	fs::path other = records / "org.darling.other";
	fs::path bundle = root / "apps" / (identifier + ".app");
	fs::path binDir = bundle / "Contents" / "MacOS";
	fs::path executable = binDir / "Owned";
	fs::path data = root / "data" / identifier;
	fs::create_directories(records);
	fs::create_directories(binDir);
	fs::create_directories(data);
	fs::copy_file(argv[2], executable);
	check(chmod(executable.c_str(), 0755) == 0, "protect owned Mach-O");
	std::string applicable = record(hash);
	write(registration, applicable);

	reject(root, "../escape", "enrollment requires the host administrator and a valid record name");
	reject(root / ".." / root.filename(), identifier, "enrollment root or its ancestors are not protected");
	fs::path alias = root.parent_path() / (root.filename().string() + "-symlink");
	fs::create_directory_symlink(root, alias);
	reject(alias, identifier, "enrollment root or its ancestors are not protected");
	fs::remove(alias);
	check(chmod(root.c_str(), 0777) == 0, "open up test root");
	reject(root, identifier, "enrollment root or its ancestors are not protected");
	check(chmod(root.c_str(), 0755) == 0, "restore test root permissions");


	write(registration, record(hash, 0));
	reject(root, identifier, "invalid enrollment record");
	write(registration, record(hash, 61010, 65534));
	reject(root, identifier, "invalid enrollment record");
	write(registration, record(hash, 61010, 61011, "Contents/MacOS//Owned"));
	reject(root, identifier, "invalid enrollment record");
	write(registration, applicable + "uid=61020\n");
	reject(root, identifier, "invalid enrollment record");
	write(registration, applicable);
	write(other, record(hash, 61010, 61012));
	reject(root, identifier, "enrollments reuse a host UID or GID");
	write(other, record(hash, 61012, 61011));
	reject(root, identifier, "enrollments reuse a host UID or GID");
	fs::remove(other);
	check(chmod(registration.c_str(), 0666) == 0, "make record writable by a guest");
	reject(root, identifier, "invalid enrollment record");
	check(chmod(registration.c_str(), 0644) == 0, "restore record permissions");
	fs::rename(registration, root / "copied-record");
	fs::create_symlink(root / "copied-record", registration);
	reject(root, identifier, "invalid enrollment record");
	fs::remove(registration);
	fs::rename(root / "copied-record", registration);

	reject(root, "org.darling.unknown", "no matching enrollment");
	write(registration, record(hash, 1, 61011));
	reject(root, identifier, "enrollment requires unused host UID and GID");
	write(registration, record(hash, 61010, 61011, "Contents/MacOS/../Owned"));
	reject(root, identifier, "enrolled executable is not a protected executable file");
	write(registration, applicable);
	check(chmod(binDir.c_str(), 0775) == 0, "make executable parent group writable");
	reject(root, identifier, "enrolled executable is not a protected executable file");
	check(chmod(binDir.c_str(), 0755) == 0, "restore executable parent permissions");
	fs::rename(executable, root / "copied-image");
	fs::create_symlink(root / "copied-image", executable);
	reject(root, identifier, "enrolled executable is not a protected executable file");
	fs::remove(executable);
	fs::rename(root / "copied-image", executable);

	write(registration, record(std::string(hash.size(), '0')));
	reject(root, identifier, "enrolled executable does not match the approved signing identity");
	write(registration, applicable);
	fs::rename(executable, root / "approved-image");
	fs::copy_file(argv[3], executable);
	check(chmod(executable.c_str(), 0755) == 0, "protect alternate Mach-O");
	auto alternateFd = ContainerEnrollment::Descriptor(open(executable.c_str(), O_RDONLY | O_CLOEXEC));
	auto alternate = CodeSigning::verifyImage(alternateFd.get(), 0, CodeSigning::Checks::Enforce, {});
	check(alternate.state.status == dserver_cs_status_valid && identifier == alternate.state.identifier,
		"replacement preserves the signing identifier with independently valid code");
	reject(root, identifier, "enrolled executable does not match the approved signing identity");
	fs::remove(executable);
	fs::rename(root / "approved-image", executable);

	reject(root, identifier, "enrolled Data must be accessible only to its assigned UID and GID");
	check(chmod(data.c_str(), 0700) == 0, "make owned Data private");
	if (restricted) {
		check(chown(data.c_str(), 61010, 61011) == -1 && errno == EINVAL, "distinct IDs unavailable in single-mapped fixture");
		reject(root, identifier, "enrolled Data must be accessible only to its assigned UID and GID");
		return 0;
	}

	check(chown(executable.c_str(), 61010, 61011) == 0, "make executable guest-owned");
	reject(root, identifier, "enrolled executable is not a protected executable file");
	check(chown(executable.c_str(), 0, 0) == 0, "restore executable ownership");
	check(chown(data.c_str(), 61011, 61011) == 0, "assign Data to the wrong host UID");
	reject(root, identifier, "enrolled Data must be accessible only to its assigned UID and GID");
	check(chown(data.c_str(), 61010, 61011) == 0, "assign dedicated Data owner");
	check(chmod(data.c_str(), 0750) == 0, "allow group Data access");
	reject(root, identifier, "enrolled Data must be accessible only to its assigned UID and GID");
	check(chmod(data.c_str(), 0700) == 0, "restore private Data permissions");
	fs::rename(data, root / "copied-data");
	fs::create_directory_symlink(root / "copied-data", data);
	reject(root, identifier, "enrolled Data must be accessible only to its assigned UID and GID");
	fs::remove(data);
	fs::rename(root / "copied-data", data);

	std::string error;
	auto result = ContainerEnrollment::read(root, identifier, error);
	check(result && error.empty() && result->uid == 61010 && result->gid == 61011 && result->guestUid == 501,
		"read valid root enrollment");
	struct stat held, expected;
	check(fstat(result->executable.get(), &held) == 0 && stat(executable.c_str(), &expected) == 0
		&& held.st_ino == expected.st_ino && held.st_dev == expected.st_dev, "return same verified executable descriptor");
	check(fstat(result->data.get(), &held) == 0 && held.st_uid == result->uid, "return exact owned Data descriptor");
	checkStartupMount(root, identifier);
	if (argc == 5) {
		checkBootstrapWorker(root, identifier, argv[4]);
	}
	fs::rename(executable, root / "old-image");
	fs::copy_file(argv[3], executable);
	check(chmod(executable.c_str(), 0755) == 0, "protect alternate Mach-O");
	reject(root, identifier, "enrolled executable does not match the approved signing identity");
	check(fstat(result->executable.get(), &held) == 0 && held.st_ino == expected.st_ino && held.st_dev == expected.st_dev,
		"verified executable descriptor is not redirected by pathname replacement");
	return 0;
}
