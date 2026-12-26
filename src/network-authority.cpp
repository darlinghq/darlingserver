/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/network-authority.hpp>
#include <darlingserver/utility.hpp>

#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/if_tun.h>
#include <linux/nsfs.h>
#include <memory>
#include <string_view>
#include <sys/ioctl.h>
#include <sys/stat.h>

#ifndef TUNGETDEVNETNS
	#define TUNGETDEVNETNS _IO('T', 227) // added after Linux 4.18; older kernel headers do not name it
#endif

namespace {
    using DarlingServer::FD;

    struct CloseFile {
        void operator()(FILE* file) const { fclose(file); }
    };

    struct Credentials {
        unsigned long long effectiveCapabilities = 0;
        unsigned effectiveUID = 0;
    };

    bool parseCredentials(int procDirectory, Credentials& credentials) {
        FD status(openat(procDirectory, "status", O_RDONLY | O_CLOEXEC));
        if (!status)
            return false;
        std::unique_ptr<FILE, CloseFile> file(fdopen(status.fd(), "r"));
        if (!file)
            return false;
        status.extract();

        char* line = nullptr;
        size_t capacity = 0;
        bool haveUID = false;
        bool haveCapabilities = false;
        for (ssize_t length; (length = getline(&line, &capacity, file.get())) >= 0;) {
            std::string_view field(line, length);
            if (field.substr(0, 4) == "Uid:") {
                unsigned realUID;
                haveUID = sscanf(line + 4, "%u %u", &realUID, &credentials.effectiveUID) == 2;
            } else if (field.substr(0, 8) == "CapEff:\t") {
                auto result = std::from_chars(line + 8, line + length, credentials.effectiveCapabilities, 16);
                haveCapabilities = result.ec == std::errc{} && result.ptr == line + length - 1;
            }
            if (haveUID && haveCapabilities)
                break;
        }
        free(line);
        return haveUID && haveCapabilities;
    }

    bool equal(const struct stat& a, const struct stat& b) {
        return a.st_dev == b.st_dev && a.st_ino == b.st_ino;
    }

    bool ownsNamespace(int userNamespace, unsigned effectiveUID) {
        std::unique_ptr<FILE, CloseFile> overflowFile(fopen("/proc/sys/kernel/overflowuid", "re"));
        unsigned overflowUID;
        if (!overflowFile || fscanf(overflowFile.get(), "%u", &overflowUID) != 1 ||
            effectiveUID == overflowUID)
            return false;
        uid_t ownerUID;
        return ioctl(userNamespace, NS_GET_OWNER_UID, &ownerUID) == 0 && ownerUID == effectiveUID;
    }
}

int DarlingServer::checkTunnelNetworkAuthority(int tunnel, int procDirectory) {
    FD network(ioctl(tunnel, TUNGETDEVNETNS));
    if (!network)
        return -errno;
    FD owner(ioctl(network.fd(), NS_GET_USERNS));
    if (!owner)
        return -errno;

    FD caller(openat(procDirectory, "ns/user", O_RDONLY | O_CLOEXEC));
    struct stat identity;
    struct stat current;
    Credentials credentials;
    if (!caller || fstat(caller.fd(), &identity) < 0 ||
        !parseCredentials(procDirectory, credentials) ||
        fstatat(procDirectory, "ns/user", &current, 0) < 0 ||
        !equal(identity, current))
        return -EPERM;

    // A capability in an ancestor user namespace applies to its descendants.
    // A child namespace's capability does not apply to a parent.
    while (fstat(owner.fd(), &current) == 0) {
        if (equal(identity, current))
            return (credentials.effectiveCapabilities & (1ULL << CAP_NET_ADMIN)) ? 0 : -EPERM;

        FD parent(ioctl(owner.fd(), NS_GET_PARENT));
        if (!parent || fstat(parent.fd(), &current) < 0)
            break;
        // An unmapped owner is reported as the kernel's overflow UID.
        if (equal(identity, current) && ownsNamespace(owner.fd(), credentials.effectiveUID))
            return 0;
        owner = std::move(parent);
    }
    return -EPERM;
}
