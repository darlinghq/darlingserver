/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/container-data-mount.hpp>

#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <iostream>
#include <sched.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace DarlingServer::ContainerEnrollment;

static void check(bool result, const char* message, const std::string& error = {}) {
	std::cout << (result ? "PASS " : "FAIL ") << message;
	if (!error.empty()) {
		std::cout << " [" << error << ']';
	}
	std::cout << std::endl;
	if (!result) {
		std::exit(1);
	}
}

static void io(int fd, void* value, size_t size, bool writing) {
	auto* cursor = static_cast<char*>(value);
	while (size) {
		ssize_t count = writing ? write(fd, cursor, size) : read(fd, cursor, size);
		if (count < 0 && errno == EINTR) {
			continue;
		}
		if (count <= 0) {
			check(false, "synchronize owned processes");
		}
		size -= static_cast<size_t>(count);
		cursor += count;
	}
}

static void writeMarker(const fs::path& data, uid_t uid, gid_t gid, const std::string& value) {
	fs::create_directory(data);
	std::ofstream out(data / "marker");
	out << value;
	out.close();
	check(static_cast<bool>(out) && chown((data / "marker").c_str(), uid, gid) == 0
		&& chmod((data / "marker").c_str(), 0600) == 0 && chown(data.c_str(), uid, gid) == 0
		&& chmod(data.c_str(), 0700) == 0, "seed owned Data");
}

static std::string readMarker(const fs::path& path) {
	std::ifstream contents(path);
	std::string value;
	std::getline(contents, value);
	return value;
}

static bool denied(const fs::path& path) {
	Descriptor fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
	return !fd && (errno == EACCES || errno == EPERM || errno == ENOENT);
}

struct Pipe {
	Descriptor input;
	Descriptor output;
	Pipe() {
		int fds[2];
		check(pipe2(fds, O_CLOEXEC) == 0, "create test rendezvous");
		input = Descriptor(fds[0]);
		output = Descriptor(fds[1]);
	}
};

struct Worker {
	uid_t uid;
	gid_t gid;
	std::string name;
	fs::path backing;
	Pipe command, report;
	pid_t pid = -1;
};

static void child(Worker& self, Worker& peer, const fs::path& anchor, int inheritedAnchor) {
	self.command.output = Descriptor();
	self.report.input = Descriptor();
	peer.command.input = Descriptor();
	peer.command.output = Descriptor();
	peer.report.input = Descriptor();
	peer.report.output = Descriptor();
	Descriptor data(open(self.backing.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	Record enrollment{self.name, self.uid, self.gid, 501, 0, {}, Descriptor(), Descriptor(), std::move(data)};
	std::string error;
	++enrollment.uid;
	check(!PrivateMountNamespace::enter(enrollment, error)
		&& error == "Data directory no longer matches its enrolled host identity", "reject changed owner assignment", error);
	--enrollment.uid;
	auto scope = PrivateMountNamespace::enter(enrollment, error);
	check(scope.has_value(), "enter independently private mount namespace", error);
	check(!scope->mountData(inheritedAnchor, error)
		&& error == "Data mount anchor is not protected inside this namespace", "reject anchor inherited from ancestor namespace", error);
	Descriptor anchorFd(open(anchor.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	check(static_cast<bool>(anchorFd), "open the anchor inside the private namespace");
	check(!scope->mountData(-1, error), "reject absent anchor");
	check(!scope->mountData(anchorFd.get(), error)
		&& error == "Data mount placeholder is not an empty protected directory", "reject nonempty mount placeholder", error);
	char ready = 'x';
	io(self.report.output.get(), &ready, 1, true);
	io(self.command.input.get(), &ready, 1, false);
	bool mounted = scope->mountData(anchorFd.get(), error);
	check(mounted, "attach exact Data tree by descriptor", error);
	check(!scope->mountData(anchorFd.get(), error), "refuse mount over the mounted Data tree");
	struct statvfs state;
	auto ownView = anchor / "Data" / "marker";
	check(statvfs(ownView.c_str(), &state) == 0
		&& (state.f_flag & (ST_NOSUID | ST_NODEV | ST_NOEXEC)) == (ST_NOSUID | ST_NODEV | ST_NOEXEC),
		"Data view applies nosuid, nodev and noexec");
	anchorFd = Descriptor();
	enrollment.data = Descriptor();
	check(setgroups(0, nullptr) == 0 && setresgid(self.gid, self.gid, self.gid) == 0
		&& setresuid(self.uid, self.uid, self.uid) == 0, "drop to assigned host identity");
	io(self.report.output.get(), &ready, 1, true);
	pid_t other;
	io(self.command.input.get(), &other, sizeof(other), false);
	check(readMarker(ownView) == self.name, "assigned user reads Data through its view");
	check(readMarker(self.backing / "marker") == self.name, "assigned user reads its own backing Data");
	check(denied(peer.backing / "marker"), "deny peer's backing path");
	auto procRoot = fs::path("/proc") / std::to_string(other) / "root";
	check(denied(procRoot / ownView.relative_path()), "deny peer's live process-root Data view");
	io(self.report.output.get(), &ready, 1, true);
	io(self.command.input.get(), &ready, 1, false);
	_exit(0);
}

int main(int argc, char** argv) {
	if (argc == 1) {
		std::string error;
		Record absent{"", 0, 0, 0, 0, {}, Descriptor(), Descriptor(), Descriptor()};
		check(!PrivateMountNamespace::enter(absent, error)
			&& error == "a private Data view requires a privileged supervisor",
			"ordinary caller cannot enter app Data mount mode", error);
		return 0;
	}
	if (argc != 2 || getuid() != 0) {
		return 2;
	}
	umask(0022);
	fs::path root(argv[1]);
	fs::path anchor = root / "view";
	fs::create_directories(anchor / "Data");
	check(chmod(root.c_str(), 0711) == 0 && chmod((anchor / "Data").c_str(), 0700) == 0,
		"protect fixture ancestry and mount placeholder");
	std::ofstream(anchor / "Data" / "preexisting") << "sentinel";
	Worker a{61010, 61012, "alpha", root / "alpha", Pipe(), Pipe()};
	Worker b{61011, 61013, "beta", root / "beta", Pipe(), Pipe()};
	writeMarker(a.backing, a.uid, a.gid, a.name);
	writeMarker(b.backing, b.uid, b.gid, b.name);
	Descriptor inherited(open(anchor.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
	for (auto* worker: {&a, &b}) {
		worker->pid = fork();
		check(worker->pid >= 0, "fork owned worker");
		if (worker->pid == 0) {
			child(*worker, worker == &a ? b : a, anchor, inherited.get());
		}
	}
	for (auto* worker: {&a, &b}) {
		worker->command.input = Descriptor();
		worker->report.output = Descriptor();
	}
	char ready;
	for (auto* worker: {&a, &b}) {
		io(worker->report.input.get(), &ready, 1, false);
	}
	check(fs::remove(anchor / "Data" / "preexisting"), "remove owned sentinel before successful mounts");
	for (auto* worker: {&a, &b}) {
		io(worker->command.output.get(), &ready, 1, true);
	}
	for (auto* worker: {&a, &b}) {
		io(worker->report.input.get(), &ready, 1, false);
	}
	check(!fs::exists(anchor / "Data" / "marker"), "Data mounts did not propagate to the supervisor");
	for (auto* worker: {&a, &b}) {
		auto* peer = worker == &a ? &b : &a;
		io(worker->command.output.get(), &peer->pid, sizeof(peer->pid), true);
	}
	for (auto* worker: {&a, &b}) {
		io(worker->report.input.get(), &ready, 1, false);
	}
	for (auto* worker: {&a, &b}) {
		io(worker->command.output.get(), &ready, 1, true);
		int status;
		check(waitpid(worker->pid, &status, 0) == worker->pid && WIFEXITED(status) && WEXITSTATUS(status) == 0,
			"worker finished successfully");
	}
	return 0;
}
