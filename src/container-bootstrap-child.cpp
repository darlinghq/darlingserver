/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/container-bootstrap-child.hpp>
#include <darlingserver/container-first-checkin.hpp>

#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace DarlingServer::ContainerEnrollment {
	namespace {
		// Paired with mldr/enrolled_bootstrap.h in the installed launcher.
		constexpr const char* loaderArgv0 = "darling-enrolled-loader";
		constexpr int imageFd = 3;

		bool trusted(int fd, bool regular = false) {
			struct stat st;
			return fstat(fd, &st) == 0 && st.st_uid == 0 && !(st.st_mode & (0022 | S_ISUID | S_ISGID))
				&& (regular ? S_ISREG(st.st_mode) && (st.st_mode & S_IXOTH) : S_ISDIR(st.st_mode));
		}

		Descriptor directory(int parent, const char* name) {
			Descriptor fd(openat(parent, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
			return fd && trusted(fd.get()) ? std::move(fd) : Descriptor();
		}

		bool sameFile(int a, int b) {
			struct stat first, second;
			return fstat(a, &first) == 0 && fstat(b, &second) == 0
				&& first.st_dev == second.st_dev && first.st_ino == second.st_ino;
		}

		bool exchangeByte(int fd, char byte, bool sending) {
			char received = 0;
			ssize_t count;
			do {
				count = sending ? send(fd, &byte, 1, MSG_NOSIGNAL) : recv(fd, &received, 1, 0);
			} while (count < 0 && errno == EINTR);
			return count == 1 && (sending || received == byte);
		}

		struct Boot {
			int root;
			int proc;
			int loader;
			int image;
			int null;
			int notify;
			int supervisor;
			uid_t uid;
			gid_t gid;
			std::string executable;
		};

		int childMain(void* context) {
			const auto& boot = *static_cast<const Boot*>(context);
			close(boot.supervisor);

			// This child has its own PID namespace and shares only the
			// supervisor's private mount namespace. Mount its own procfs.
			std::string procPath = "/proc/self/fd/" + std::to_string(boot.proc);
			if (mount("proc", procPath.c_str(), "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) != 0
					|| fchdir(boot.root) != 0 || chroot(".") != 0 || chdir("/") != 0
					|| setgroups(0, nullptr) != 0 || setresgid(boot.gid, boot.gid, boot.gid) != 0
					|| setresuid(boot.uid, boot.uid, boot.uid) != 0
					|| prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
					|| prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) {
				return 126;
			}

			// The root/context descriptors are still pinned; the server does
			// not receive either from the child. Wait until it arms this PID.
			if (!exchangeByte(boot.notify, 'R', true) || !exchangeByte(boot.notify, 'E', false)) {
				return 126;
			}
			close(boot.notify);
			int loader = fcntl(boot.loader, F_DUPFD_CLOEXEC, imageFd + 1);
			if (loader < 0) {
				return 126;
			}
			for (int fd = 0; fd < 3; ++fd) {
				if (dup2(boot.null, fd) < 0) {
					return 126;
				}
			}
			if (dup2(boot.image, imageFd) != imageFd || fcntl(imageFd, F_SETFD, 0) != 0) {
				return 126;
			}
#if defined(SYS_close_range) && defined(SYS_execveat)
			if ((loader > imageFd + 1 && syscall(SYS_close_range, imageFd + 1, loader - 1, 0) != 0)
					|| syscall(SYS_close_range, loader + 1, ~0U, 0) != 0) {
				return 126;
			}
			char* const argv[] = {const_cast<char*>(loaderArgv0), const_cast<char*>(boot.executable.c_str()), nullptr};
			char* const env[] = {nullptr};
			syscall(SYS_execveat, loader, "", argv, env, AT_EMPTY_PATH);
#endif
			return 126;
		}
	}

	BootstrapChild::BootstrapChild(pid_t pid, Descriptor control): _pid(pid), _control(std::move(control)) {}

	BootstrapChild::BootstrapChild(BootstrapChild&& other) noexcept:
		_pid(std::exchange(other._pid, -1)), _control(std::move(other._control)) {}

	BootstrapChild::~BootstrapChild() {
		if (_pid <= 0) {
			return;
		}
		_control = Descriptor();
		// The supervisor owns this direct child and does not reap it elsewhere.
		int status;
		pid_t result;
		do {
			result = waitpid(_pid, &status, WNOHANG);
		} while (result < 0 && errno == EINTR);
		if (result == 0) {
			kill(_pid, SIGKILL);
			do {
				result = waitpid(_pid, &status, 0);
			} while (result < 0 && errno == EINTR);
		}
	}

	std::optional<BootstrapChild> BootstrapChild::park(const StartupImage& startup, int guestRoot, std::string& error) {
		error.clear();
		if (getuid() != 0 || geteuid() != 0 || startup.hostUid() == 0 || startup.hostGid() == 0
				|| startup.sliceOffset() != 0 || startup.executable() < 0 || !trusted(guestRoot)
				|| startup.executablePath().compare(0, sizeof("Contents/MacOS/") - 1, "Contents/MacOS/") != 0) {
			error = "invalid enrolled bootstrap input";
			return {};
		}
		auto usr = directory(guestRoot, "usr");
		auto libexec = directory(usr.get(), "libexec");
		auto darling = directory(libexec.get(), "darling");
		auto proc = directory(guestRoot, "proc");
		auto applications = directory(guestRoot, "Applications");
		auto bundle = directory(applications.get(), "Enrolled.app");
		Descriptor loader(openat(darling.get(), "mldr", O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
		Descriptor null(open("/dev/null", O_RDWR | O_CLOEXEC | O_NOFOLLOW));
		if (!proc || !bundle || !sameFile(startup.bundle(), bundle.get())
				|| !loader || !trusted(loader.get(), true) || !null) {
			error = "restricted root lacks the approved bundle, proc mountpoint or trusted loader";
			return {};
		}
		std::array<unsigned char, 4> elf;
		constexpr std::array<unsigned char, 4> elfMagic{0x7f, 'E', 'L', 'F'};
		if (pread(loader.get(), elf.data(), elf.size(), 0) != static_cast<ssize_t>(elf.size()) || elf != elfMagic) {
			error = "restricted bootstrap loader is not a host ELF executable";
			return {};
		}

		int ends[2];
		if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, ends) != 0) {
			error = "cannot create the private bootstrap control socket";
			return {};
		}
		Descriptor supervisor(ends[0]), worker(ends[1]);
		Boot boot{guestRoot, proc.get(), loader.get(), startup.executable(), null.get(),
			worker.get(), supervisor.get(), startup.hostUid(), startup.hostGid(),
			"/Applications/Enrolled.app/" + startup.executablePath()};
		std::vector<char> stack(1024 * 1024);
		pid_t pid = clone(childMain, stack.data() + stack.size(), CLONE_NEWPID | SIGCHLD, &boot);
		if (pid < 0) {
			error = "cannot create the isolated bootstrap child";
			return {};
		}
		BootstrapChild child(pid, std::move(supervisor));
		worker = Descriptor();
		pollfd pending{child._control.get(), POLLIN, 0};
		if (poll(&pending, 1, 10000) != 1 || !(pending.revents & POLLIN) || !exchangeByte(child._control.get(), 'R', false)) {
			error = "isolated bootstrap child did not reach its protected root";
			return {};
		}
		return child;
	}

	bool BootstrapChild::release(const FirstCheckin& gate, std::string& error) {
		error.clear();
		if (!_control || !gate.readyFor(_pid) || !exchangeByte(_control.get(), 'E', true)) {
			error = "cannot release the enrolled bootstrap child";
			return false;
		}
		_control = Descriptor();
		return true;
	}
}
