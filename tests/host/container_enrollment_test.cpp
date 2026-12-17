/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/code-signing.hpp>
#include <darlingserver/container-enrollment.hpp>
#include <darlingserver/container-startup.hpp>

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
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

static void checkStartupMount(const fs::path& root, const std::string& identifier) {
	using namespace ContainerEnrollment;
	auto anchor = root / "startup";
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
		check(receipt && receipt->executable && receipt->data && receipt->uid == 61010 && receipt->guestUid == 501,
			"produce verified startup receipt only after the actual Data mount");
		CodeSigning::Image exact;
		check(CodeSigning::verifyLaunchImage(receipt->executable.get(), receipt->sliceOffset,
			{receipt->launchRequirement.data(), receipt->launchRequirement.size()}, {}, exact) == 0,
			"the receipt retains the exact executable and real process launch requirement");
		check(!startup->complete(anchorFd.get(), error), "consume startup receipt only once");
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

int main(int argc, char** argv) {
	if (argc != 4 && argc != 5) {
		std::cerr << "usage: container-enrollment-test ROOT SIGNED-OWNER SIGNED-ALTERNATE [single-mapped-uid]\n";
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
	fs::rename(executable, root / "old-image");
	fs::copy_file(argv[3], executable);
	check(chmod(executable.c_str(), 0755) == 0, "protect alternate Mach-O");
	reject(root, identifier, "enrolled executable does not match the approved signing identity");
	check(fstat(result->executable.get(), &held) == 0 && held.st_ino == expected.st_ino && held.st_dev == expected.st_dev,
		"verified executable descriptor is not redirected by pathname replacement");
	return 0;
}
