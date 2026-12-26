/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/kernel-control.hpp>
#include <darlingserver/network-authority.hpp>
#include <darlingserver/netsrc.hpp>
#include <darlingserver/server.hpp>

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_ether.h>
#include <linux/if_tun.h>
#include <limits>
#include <map>
#include <optional>
#include <string_view>
#include <system_error>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <unordered_map>

using DarlingServer::FD;
using DarlingServer::Monitor;
using DarlingServer::Server;
using DarlingServer::KernelControl::ChannelID;

namespace {
    // Darwin's AF_INET and AF_INET6 in the UTUN packet header.
    constexpr uint32_t darwinInet = 2;
    constexpr uint32_t darwinInet6 = 30;
    constexpr size_t maxPacket = UINT16_MAX + 40 + sizeof(uint32_t);
    constexpr unsigned batchSize = 32;
    constexpr uint8_t channelFrameVersion = 1;

    struct Packet {
        std::array<uint8_t, maxPacket> bytes;
        size_t length = 0;
    };

    // The fd already grants access to the caller's TUN queue and carries its
    // network namespace. The normal client requests packet information when
    // it creates the queue: TUNGETIFF aliases IFF_NO_PI and IFF_NOFILTER.
    int inspectTunnel(int fd, uint32_t& unit) {
        struct ifreq attached = {};
        if (ioctl(fd, TUNGETIFF, &attached) < 0)
            return -errno;
        constexpr unsigned incompatible = IFF_TAP | IFF_VNET_HDR | IFF_MULTI_QUEUE;
        if ((attached.ifr_flags & (IFF_TUN | incompatible)) != IFF_TUN)
            return -EINVAL;
        int flags = fcntl(fd, F_GETFL);
        if (flags < 0)
            return -errno;
        if ((flags & (O_ACCMODE | O_NONBLOCK)) != (O_RDWR | O_NONBLOCK))
            return -EINVAL;

        std::string_view name(attached.ifr_name, strnlen(attached.ifr_name, sizeof attached.ifr_name));
        if (name.substr(0, 4) != "utun")
            return -EINVAL;
        uint32_t index = 0;
        auto end = name.data() + name.size();
        auto parsed = std::from_chars(name.data() + 4, end, index);
        if (parsed.ec != std::errc{} || parsed.ptr != end || index == UINT32_MAX)
            return -EINVAL;
        unit = index + 1;
        return 0;
    }

    int readTunnel(int fd, Packet& packet) {
        static_assert(sizeof(struct tun_pi) == sizeof(uint32_t));
        struct tun_pi header = {};
        struct iovec vectors[] = {
            { &header, sizeof header },
            { packet.bytes.data() + sizeof header, packet.bytes.size() - sizeof header },
        };
        ssize_t size = readv(fd, vectors, 2);
        if (size < 0)
            return -errno;
        if (!size)
            return -ENXIO;
        if (static_cast<size_t>(size) <= sizeof header || (header.flags & TUN_PKT_STRIP))
            return -EMSGSIZE;

        uint32_t family;
        switch (ntohs(header.proto)) {
            case ETH_P_IP: family = darwinInet; break;
            case ETH_P_IPV6: family = darwinInet6; break;
            default: return -EAFNOSUPPORT;
        }
        family = htonl(family);
        std::memcpy(packet.bytes.data(), &family, sizeof family);
        packet.length = size;
        return 0;
    }

    int writeTunnel(int fd, Packet& packet) {
        uint32_t family;
        if (packet.length <= sizeof family)
            return -EINVAL;
        std::memcpy(&family, packet.bytes.data(), sizeof family);
        uint16_t etherType;
        unsigned version = packet.bytes[sizeof family] >> 4;
        switch (ntohl(family)) {
            case darwinInet:
                if (version != 4) return -EINVAL;
                etherType = ETH_P_IP;
                break;
            case darwinInet6:
                if (version != 6) return -EINVAL;
                etherType = ETH_P_IPV6;
                break;
            default:
                return -EAFNOSUPPORT;
        }
        struct tun_pi header = { 0, htons(etherType) };
        struct iovec vectors[] = {
            { &header, sizeof header },
            { packet.bytes.data() + sizeof family, packet.length - sizeof family },
        };
        ssize_t result = writev(fd, vectors, 2);
        return result < 0 ? -errno : static_cast<size_t>(result) == packet.length ? 0 : -EIO;
    }

    int readSocket(int fd, Packet& packet) {
        ssize_t size = recv(fd, packet.bytes.data(), packet.bytes.size(), MSG_DONTWAIT | MSG_TRUNC);
        if (size < 0)
            return -errno;
        if (size == 0)
            return -ENODATA;
        if (static_cast<size_t>(size) > packet.bytes.size())
            return -EMSGSIZE;
        packet.length = size;
        return 0;
    }

    int writeSocket(int fd, Packet& packet) {
        ssize_t size = send(fd, packet.bytes.data(), packet.length, MSG_DONTWAIT | MSG_NOSIGNAL);
        return size < 0 ? -errno : static_cast<size_t>(size) == packet.length ? 0 : -EIO;
    }

    int readChannel(int fd, Packet& packet) {
        uint8_t version;
        struct iovec vectors[] = {
            { &version, sizeof version },
            { packet.bytes.data(), packet.bytes.size() },
        };
        struct msghdr message = {};
        message.msg_iov = vectors;
        message.msg_iovlen = 2;
        ssize_t size = recvmsg(fd, &message, MSG_DONTWAIT);
        if (size < 0)
            return -errno;
        if (size == 0)
            return -ENODATA;
        if ((message.msg_flags & MSG_TRUNC) || version != channelFrameVersion || size == 1)
            return -EMSGSIZE;
        packet.length = size - 1;
        return 0;
    }

    int writeChannel(int fd, Packet& packet) {
        uint8_t version = channelFrameVersion;
        struct iovec vectors[] = {
            { &version, sizeof version },
            { packet.bytes.data(), packet.length },
        };
        struct msghdr message = {};
        message.msg_iov = vectors;
        message.msg_iovlen = 2;
        ssize_t size = sendmsg(fd, &message, MSG_DONTWAIT | MSG_NOSIGNAL);
        return size < 0 ? -errno : static_cast<size_t>(size) == packet.length + 1 ? 0 : -EIO;
    }

    using PacketIO = int (*)(int, Packet&);

    bool relay(int from, int to, Packet& pending, PacketIO read, PacketIO write, bool peerClosed = false) {
        for (unsigned i = 0; i < batchSize; ++i) {
            if (pending.length == 0) {
                int status = read(from, pending);
                if (status == -EAGAIN || status == -ENODATA)
                    return !peerClosed;
                if (status == -EINTR || status == -EMSGSIZE || status == -EAFNOSUPPORT)
                    continue;
                if (status < 0)
                    return false;
            }
            int status = write(to, pending);
            if (status == -EINTR)
                continue;
            if (status == -EAGAIN)
                return true;
            pending.length = 0;
            if (status < 0 && status != -EINVAL && status != -EAFNOSUPPORT && status != -EMSGSIZE)
                return false;
        }
        return true;
    }

    int socketCookie(int fd, uint64_t& cookie) {
        socklen_t length = sizeof cookie;
        if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &length) < 0)
            return -errno;
        return length == sizeof cookie ? 0 : -EINVAL;
    }

    struct Connection {
        struct Link {
            std::shared_ptr<Monitor> tunnelMonitor;
            Packet toTunnel;
            Packet toSocket;
        };

        struct Channel {
            ChannelID id;
            uint64_t owner;
            std::shared_ptr<Monitor> peer;
        };

        uint64_t cookie = 0;
        std::mutex lock;
        std::shared_ptr<Monitor> socketMonitor;
        std::unique_ptr<Link> link;
        std::optional<Channel> channel;
        uint32_t unit = 0;
        bool closed = false;
        // Connected to the source-address control rather than a tunnel.
        bool netSource = false;
    };

    std::mutex registryLock;
    std::unordered_map<uint64_t, std::shared_ptr<Connection>> registry;
    std::map<ChannelID, std::weak_ptr<Connection>> channels;

    std::shared_ptr<Connection> lookup(int fd) {
        uint64_t cookie;
        if (socketCookie(fd, cookie) < 0)
            return {};
        std::lock_guard guard(registryLock);
        auto entry = registry.find(cookie);
        return entry == registry.end() ? nullptr : entry->second;
    }

    void closeConnection(Connection& connection) {
        Server::sharedInstance().removeMonitor(connection.socketMonitor);
        if (connection.link)
            Server::sharedInstance().removeMonitor(connection.link->tunnelMonitor);
        if (connection.channel && connection.channel->peer)
            Server::sharedInstance().removeMonitor(connection.channel->peer);
        connection.closed = true;
        connection.link.reset();
        connection.socketMonitor.reset();
        std::lock_guard guard(registryLock);
        if (connection.channel)
            channels.erase(connection.channel->id);
        registry.erase(connection.cookie);
    }

    void updateMonitoring(Connection& connection) {
        auto& link = *connection.link;
        const auto& endpoint = connection.channel ? connection.channel->peer : connection.socketMonitor;
        Monitor::Event socketEvents = Monitor::Event::HangUp;
        Monitor::Event tunnelEvents = Monitor::Event::HangUp;
        if (endpoint) {
            // Watch only the side that can make each direction progress.
            if (link.toTunnel.length)
                tunnelEvents = tunnelEvents | Monitor::Event::Writable;
            else
                socketEvents = socketEvents | Monitor::Event::Readable;
            if (link.toSocket.length)
                socketEvents = socketEvents | Monitor::Event::Writable;
            else
                tunnelEvents = tunnelEvents | Monitor::Event::Readable;
            endpoint->setEvents(socketEvents);
        }
        if (connection.channel)
            connection.socketMonitor->setEvents(Monitor::Event::HangUp);
        link.tunnelMonitor->setEvents(tunnelEvents);
    }

    void closeChannelPeer(Connection& connection) {
        Server::sharedInstance().removeMonitor(connection.channel->peer);
        connection.channel->peer.reset();
        updateMonitoring(connection);
    }

    void service(const std::weak_ptr<Connection>& weak, const std::shared_ptr<Monitor>& ready, Monitor::Event events) {
        auto connection = weak.lock();
        if (!connection)
            return;
        std::lock_guard guard(connection->lock);
        if (connection->closed)
            return;
        if (connection->netSource) {
            bool open = !(events & (Monitor::Event::Error | Monitor::Event::HangUp));
            if (!!(events & Monitor::Event::Readable))
                open = DarlingServer::NetSource::serve(ready->fd()->fd()) && open;
            if (!open)
                closeConnection(*connection);
            return;
        }
        auto& link = connection->link;
        auto endpoint = connection->channel ? connection->channel->peer : connection->socketMonitor;
        if (link && endpoint && ready == endpoint && !!(events & Monitor::Event::HangUp)) {
            // A final send may already be queued when the client closes. Drain
            // it before dropping the TUN fd, with the same per-event budget.
            int socket = ready->fd()->fd();
            int tunnel = link->tunnelMonitor->fd()->fd();
            auto read = connection->channel ? readChannel : readSocket;
            if (relay(socket, tunnel, link->toTunnel, read, writeTunnel, true) && !link->toTunnel.length)
                return;
            if (connection->channel)
                closeChannelPeer(*connection);
            else
                closeConnection(*connection);
            return;
        }
        const bool control = ready == connection->socketMonitor;
        const bool tunnelReady = link && ready == link->tunnelMonitor;
        if (!control && !tunnelReady && ready != endpoint)
            return; // Closing a channel can leave one event in the current epoll batch.
        if (!!(events & (Monitor::Event::Error | Monitor::Event::HangUp))) {
            if (!control && !tunnelReady && connection->channel)
                closeChannelPeer(*connection);
            else
                closeConnection(*connection);
            return;
        }

        if (!link || !endpoint || (control && connection->channel))
            return;
        int socket = endpoint->fd()->fd();
        int tunnel = link->tunnelMonitor->fd()->fd();
        auto read = connection->channel ? readChannel : readSocket;
        auto write = connection->channel ? writeChannel : writeSocket;
        if (!relay(socket, tunnel, link->toTunnel, read, writeTunnel) ||
            !relay(tunnel, socket, link->toSocket, readTunnel, write)) {
            if (connection->channel)
                closeChannelPeer(*connection);
            else
                closeConnection(*connection);
            return;
        }
        updateMonitoring(*connection);
    }

    std::shared_ptr<Monitor> monitor(std::shared_ptr<FD> fd,
        const std::shared_ptr<Connection>& connection, Monitor::Event events) {
        std::weak_ptr<Connection> weak = connection;
        return std::make_shared<Monitor>(std::move(fd), events, false, false,
            [weak](std::shared_ptr<Monitor> descriptor, Monitor::Event ready) { service(weak, descriptor, ready); });
    }
}

int DarlingServer::KernelControl::openSocket(FD& client) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) < 0)
        return -errno;
    FD serverEnd(pair[0]);
    FD guestEnd(pair[1]);

    uint64_t cookie;
    int status = socketCookie(guestEnd.fd(), cookie);
    if (status < 0)
        return status;
    auto connection = std::make_shared<Connection>();
    connection->cookie = cookie;
    connection->socketMonitor = monitor(std::make_shared<FD>(std::move(serverEnd)),
        connection, Monitor::Event::HangUp);
    {
        std::lock_guard guard(registryLock);
        if (!registry.emplace(cookie, connection).second)
            return -EEXIST;
    }
    try {
        Server::sharedInstance().addMonitor(connection->socketMonitor);
    } catch (const std::system_error& error) {
        std::lock_guard guard(registryLock);
        registry.erase(cookie);
        return -error.code().value();
    } catch (...) {
        std::lock_guard guard(registryLock);
        registry.erase(cookie);
        throw;
    }
    client = std::move(guestEnd);
    return 0;
}

int DarlingServer::KernelControl::querySocket(int client, uint32_t& unit) {
    auto connection = lookup(client);
    if (!connection)
        return -ENOTTY;
    std::lock_guard guard(connection->lock);
    if (connection->closed)
        return -ENOTCONN;
    unit = connection->unit;
    return 0;
}

int DarlingServer::KernelControl::attachUtun(int client, FD tunnel, uint32_t& unit) {
    auto connection = lookup(client);
    if (!connection)
        return -ENOTTY;
    std::lock_guard guard(connection->lock);
    if (connection->closed)
        return -ENOTCONN;
    if (connection->link)
        return -EISCONN;
    int status = inspectTunnel(tunnel.fd(), unit);
    if (status < 0)
        return status;

    auto link = std::make_unique<Connection::Link>();
    link->tunnelMonitor = monitor(std::make_shared<FD>(std::move(tunnel)), connection,
        Monitor::Event::Readable | Monitor::Event::HangUp);
    try {
        Server::sharedInstance().addMonitor(link->tunnelMonitor);
        try {
            connection->socketMonitor->setEvents(Monitor::Event::Readable | Monitor::Event::HangUp);
        } catch (...) {
            Server::sharedInstance().removeMonitor(link->tunnelMonitor);
            throw;
        }
    } catch (const std::system_error& error) {
        return -error.code().value();
    }
    connection->link = std::move(link);
    connection->unit = unit;
    return 0;
}

int DarlingServer::KernelControl::attachNetSource(int client) {
    auto connection = lookup(client);
    if (!connection)
        return -ENOTTY;
    std::lock_guard guard(connection->lock);
    if (connection->closed)
        return -ENOTCONN;
    if (connection->link || connection->netSource)
        return -EISCONN;
    try {
        connection->socketMonitor->setEvents(Monitor::Event::Readable | Monitor::Event::HangUp);
    } catch (const std::system_error& error) {
        return -error.code().value();
    }
    connection->netSource = true;
    return 0;
}

int DarlingServer::KernelControl::enableChannel(int client, int callerProcDirectory,
    uint64_t callerIdentity) {
    auto connection = lookup(client);
    if (!connection)
        return -ENOTTY;
    std::lock_guard guard(connection->lock);
    if (!connection->link)
        return -EINVAL;
    int status = checkTunnelNetworkAuthority(connection->link->tunnelMonitor->fd()->fd(),
        callerProcDirectory);
    if (status < 0)
        return status;
    if (connection->channel)
        return -EEXIST;

    ChannelID id;
    if (getentropy(id.data(), id.size()) < 0)
        return -errno;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    {
        std::lock_guard registryGuard(registryLock);
        if (!channels.emplace(id, connection).second)
            return -EAGAIN;
    }
    connection->channel.emplace(Connection::Channel{id, callerIdentity, {}});
    try {
        updateMonitoring(*connection);
    } catch (const std::system_error& error) {
        connection->channel.reset();
        std::lock_guard registryGuard(registryLock);
        channels.erase(id);
        return -error.code().value();
    }
    return 0;
}

int DarlingServer::KernelControl::disableChannel(int client) {
    auto connection = lookup(client);
    if (!connection)
        return -ENOTTY;
    std::lock_guard guard(connection->lock);
    if (!connection->link)
        return -EINVAL;
    if (!connection->channel)
        return -ENXIO;
    auto& channel = *connection->channel;
    if (channel.peer)
        Server::sharedInstance().removeMonitor(channel.peer);
    {
        std::lock_guard registryGuard(registryLock);
        channels.erase(channel.id);
    }
    connection->channel.reset();
    updateMonitoring(*connection);
    return 0;
}

int DarlingServer::KernelControl::getChannelID(int client, ChannelID& id) {
    auto connection = lookup(client);
    if (!connection)
        return -ENOTTY;
    std::lock_guard guard(connection->lock);
    if (!connection->link)
        return -EINVAL;
    if (!connection->channel)
        return -ENXIO;
    id = connection->channel->id;
    return 0;
}

int DarlingServer::KernelControl::openChannel(const ChannelID& id, uint64_t callerIdentity, FD& client) {
    std::shared_ptr<Connection> connection;
    {
        std::lock_guard guard(registryLock);
        auto entry = channels.find(id);
        if (entry != channels.end())
            connection = entry->second.lock();
    }
    if (!connection)
        return -ENOENT;
    std::lock_guard guard(connection->lock);
    if (connection->closed || !connection->channel || connection->channel->id != id)
        return -ENOENT;
    auto& channel = *connection->channel;
    if (channel.owner != callerIdentity)
        return -EACCES;
    if (channel.peer)
        return -EBUSY;

    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) < 0)
        return -errno;
    FD serverEnd(pair[0]);
    FD guestEnd(pair[1]);
    int offset = 0;
    if (setsockopt(guestEnd.fd(), SOL_SOCKET, SO_PEEK_OFF, &offset, sizeof offset) < 0)
        return -errno;

    auto peer = monitor(std::make_shared<FD>(std::move(serverEnd)), connection, Monitor::Event::HangUp);
    Server::sharedInstance().addMonitor(peer);
    channel.peer = peer;
    try {
        updateMonitoring(*connection);
    } catch (const std::system_error& error) {
        Server::sharedInstance().removeMonitor(peer);
        channel.peer.reset();
        return -error.code().value();
    }
    client = std::move(guestEnd);
    return 0;
}
