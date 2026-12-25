/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/route-socket.hpp>
#include <darlingserver/route-lookup.hpp>
#include <darlingserver/monitor.hpp>
#include <darlingserver/server.hpp>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <linux/rtnetlink.h>
#include <map>
#include <mutex>
#include <net/if_arp.h>
#include <sys/socket.h>
#include <system_error>
#include <unistd.h>

using DarlingServer::FD;
using DarlingServer::Monitor;
using DarlingServer::Server;
using namespace DarlingServer::RouteLookup;

// Messages follow the layout of <net/route.h> and <net/if_dl.h> in the macOS
// SDK, which is the same for 32-bit and 64-bit programs. The replies follow
// route(4): an RTM_GET message comes back to the socket it was written to,
// marked RTF_DONE, with the destination, gateway and netmask of the matching
// route and, when RTA_IFP was asked for, the interface and its address.
//
// Differences from the kernel:
// - Messages are answered by the server, but before write(2) returns, as
//   libsystem_kernel waits for the answer (RouteSocket::sync). A request
//   that fails still comes back with rtm_errno set, as it does on macOS, but
//   write(2) itself does not fail.
// - RTM_GET_SILENT (a private variant of RTM_GET that the kernel answers
//   only to the sender, as an RTM_GET) is answered like RTM_GET.
// - Only the socket that wrote a message receives its answer, and no
//   unsolicited messages (interface or address changes) are sent.
// - rtm_pid is the process that opened the socket, also for messages written
//   by a child that inherited it.
// - The routing table cannot be changed: RTM_ADD, RTM_DELETE, RTM_CHANGE and
//   RTM_LOCK are answered with EPERM.

namespace {
    namespace Darwin {
        constexpr uint8_t afUnspec = 0;
        constexpr uint8_t afInet = 2;
        constexpr uint8_t afLink = 18;
        constexpr uint8_t afInet6 = 30;

        constexpr uint8_t rtmVersion = 5;
        constexpr uint8_t rtmAdd = 1;
        constexpr uint8_t rtmDelete = 2;
        constexpr uint8_t rtmChange = 3;
        constexpr uint8_t rtmGet = 4;
        constexpr uint8_t rtmLock = 8;
        constexpr uint8_t rtmGetSilent = 0x11;

        constexpr int rtfUp = 0x1;
        constexpr int rtfGateway = 0x2;
        constexpr int rtfHost = 0x4;
        constexpr int rtfReject = 0x8;
        constexpr int rtfDone = 0x40;
        constexpr int rtfStatic = 0x800;
        constexpr int rtfBlackhole = 0x1000;
        constexpr int rtfLocal = 0x200000;
        constexpr int rtfBroadcast = 0x400000;
        constexpr int rtfMulticast = 0x800000;

        constexpr int rtaDst = 0x1;
        constexpr int rtaGateway = 0x2;
        constexpr int rtaNetmask = 0x4;
        constexpr int rtaIfp = 0x10;
        constexpr int rtaIfa = 0x20;
        constexpr int rtaxMax = 8;

        constexpr uint8_t iftOther = 0x1;
        constexpr uint8_t iftEther = 0x6;
        constexpr uint8_t iftLoop = 0x18;

        // Darwin errno values that differ from Linux.
        constexpr int errnoNoBufs = 55;
        constexpr int errnoOpNotSupp = 45;
        constexpr int errnoProtoNoSupport = 43;
        constexpr int errnoSrch = 3;
        constexpr int errnoPerm = 1;
        constexpr int errnoInval = 22;

        struct Metrics {
            uint32_t locks, mtu, hopcount;
            int32_t expire;
            uint32_t recvpipe, sendpipe, ssthresh, rtt, rttvar, pksent, state;
            uint32_t filler[3];
        };

        struct MessageHeader {
            uint16_t msglen;
            uint8_t version;
            uint8_t type;
            uint16_t index;
            int32_t flags;
            int32_t addrs;
            int32_t pid;
            int32_t seq;
            int32_t error;
            int32_t use;
            uint32_t inits;
            Metrics rmx;
        };
        static_assert(sizeof(MessageHeader) == 92, "rt_msghdr is 92 bytes");

        struct SockaddrIn {
            uint8_t len, family;
            uint16_t port;
            uint8_t addr[4];
            uint8_t zero[8];
        };
        static_assert(sizeof(SockaddrIn) == 16);

        struct SockaddrIn6 {
            uint8_t len, family;
            uint16_t port;
            uint32_t flowinfo;
            uint8_t addr[16];
            uint32_t scope;
        };
        static_assert(sizeof(SockaddrIn6) == 28);

        struct SockaddrDl {
            uint8_t len, family;
            uint16_t index;
            uint8_t type, nlen, alen, slen;
            char data[12];
        };
        static_assert(sizeof(SockaddrDl) == 20);
    }

    constexpr size_t maxMessage = 2048;
    constexpr unsigned batchSize = 32;

    size_t roundUp(size_t length) {
        // Each sockaddr in a routing message takes a multiple of 4 bytes, and
        // an empty one still takes 4.
        return length ? (length + 3) & ~size_t(3) : 4;
    }

    uint8_t darwinInterfaceType(const Interface& interface) {
        switch (interface.hardwareType) {
            case ARPHRD_ETHER: return Darwin::iftEther;
            case ARPHRD_LOOPBACK: return Darwin::iftLoop;
            default: return Darwin::iftOther;
        }
    }

    class Writer {
        uint8_t* _base;
        size_t _capacity;
        size_t _used;
    public:
        Writer(uint8_t* base, size_t capacity, size_t used): _base(base), _capacity(capacity), _used(used) {}
        size_t used() const { return _used; }

        void* reserve(size_t length) {
            size_t step = roundUp(length);
            if (_used + step > _capacity)
                return nullptr;
            void* position = _base + _used;
            std::memset(position, 0, step);
            _used += step;
            return position;
        }

        bool address(const Address& address, unsigned scope) {
            if (address.family == AF_INET) {
                auto sin = static_cast<Darwin::SockaddrIn*>(reserve(sizeof(Darwin::SockaddrIn)));
                if (!sin) return false;
                sin->len = sizeof *sin;
                sin->family = Darwin::afInet;
                std::memcpy(sin->addr, address.bytes, 4);
                return true;
            }
            auto sin6 = static_cast<Darwin::SockaddrIn6*>(reserve(sizeof(Darwin::SockaddrIn6)));
            if (!sin6) return false;
            sin6->len = sizeof *sin6;
            sin6->family = Darwin::afInet6;
            std::memcpy(sin6->addr, address.bytes, 16);
            if (address.linkLocal() && scope) {
                // Like the BSD kernels, routing messages carry the zone of a
                // link-local address both in sin6_scope_id and embedded in the
                // second 16-bit word of the address.
                sin6->scope = scope;
                sin6->addr[2] = scope >> 8;
                sin6->addr[3] = scope & 0xff;
            }
            return true;
        }

        bool netmask(int family, unsigned prefix) {
            if (prefix == 0) {
                // An all-zero mask is an empty sockaddr, as on macOS.
                return reserve(0) != nullptr;
            }
            Address mask;
            mask.family = family;
            for (unsigned bit = 0; bit < prefix && bit < mask.size() * 8; ++bit)
                mask.bytes[bit / 8] |= 0x80 >> (bit % 8);
            return address(mask, 0);
        }

        bool link(unsigned index, const Interface& interface) {
            size_t nameLength = strnlen(interface.name, IFNAMSIZ);
            size_t data = nameLength + interface.hardwareLength;
            size_t length = offsetof(Darwin::SockaddrDl, data) + (data > 12 ? data : 12);
            auto dl = static_cast<Darwin::SockaddrDl*>(reserve(length));
            if (!dl) return false;
            dl->len = length;
            dl->family = Darwin::afLink;
            dl->index = index;
            dl->type = darwinInterfaceType(interface);
            dl->nlen = nameLength;
            dl->alen = interface.hardwareLength;
            auto bytes = reinterpret_cast<uint8_t*>(dl) + offsetof(Darwin::SockaddrDl, data);
            std::memcpy(bytes, interface.name, nameLength);
            std::memcpy(bytes + nameLength, interface.hardware, interface.hardwareLength);
            return true;
        }
    };

    // Returns the Darwin errno for a request that cannot be answered, or 0.
    int answerGet(const uint8_t* request, size_t length, uint8_t* reply, size_t& replyLength) {
        Darwin::MessageHeader header;
        std::memcpy(&header, request, sizeof header);
        if (!(header.addrs & Darwin::rtaDst))
            return Darwin::errnoInval;

        // The destination is the first sockaddr after the header.
        size_t offset = sizeof header;
        if (offset + 2 > length)
            return Darwin::errnoInval;
        uint8_t saLength = request[offset];
        uint8_t saFamily = request[offset + 1];
        Address destination;
        if (saFamily == Darwin::afInet && saLength >= 8 && offset + 8 <= length) {
            destination.family = AF_INET;
            std::memcpy(destination.bytes, request + offset + 4, 4);
        } else if (saFamily == Darwin::afInet6 && saLength >= 24 && offset + 24 <= length) {
            destination.family = AF_INET6;
            std::memcpy(destination.bytes, request + offset + 8, 16);
            if (destination.linkLocal()) {
                // An embedded zone is not part of the address Linux expects.
                destination.bytes[2] = destination.bytes[3] = 0;
            }
        } else {
            return Darwin::errnoInval;
        }

        Route entry, resolved;
        int status = lookup(destination, 0, true, entry);
        if (status == 0)
            status = lookup(destination, 0, false, resolved);
        if (status < 0)
            return Darwin::errnoSrch;

        unsigned index = resolved.interface ? resolved.interface : entry.interface;
        Interface interface;
        bool haveInterface = index && describeInterface(index, interface);

        int flags = Darwin::rtfUp | Darwin::rtfDone;
        bool host = entry.prefix == destination.size() * 8;
        if (host)
            flags |= Darwin::rtfHost;
        switch (entry.type) {
            case RTN_LOCAL: flags |= Darwin::rtfLocal; break;
            case RTN_BROADCAST: flags |= Darwin::rtfBroadcast; break;
            case RTN_MULTICAST: flags |= Darwin::rtfMulticast; break;
            case RTN_BLACKHOLE: flags |= Darwin::rtfBlackhole; break;
            case RTN_UNREACHABLE:
            case RTN_PROHIBIT: flags |= Darwin::rtfReject; break;
        }
        if (entry.gateway.family)
            flags |= Darwin::rtfGateway;
        if (entry.protocol != RTPROT_KERNEL && entry.type == RTN_UNICAST)
            flags |= Darwin::rtfStatic;

        Writer writer(reply, maxMessage, sizeof header);
        int addresses = Darwin::rtaDst;
        bool ok = writer.address(entry.destination, index);

        if (entry.gateway.family) {
            ok = ok && writer.address(entry.gateway, index);
            addresses |= Darwin::rtaGateway;
        } else if (entry.type == RTN_LOCAL) {
            // A local address is its own gateway.
            ok = ok && writer.address(destination, index);
            addresses |= Darwin::rtaGateway;
        } else if (haveInterface) {
            // A route to a directly connected network names the interface.
            ok = ok && writer.link(index, interface);
            addresses |= Darwin::rtaGateway;
        }
        if (!host) {
            ok = ok && writer.netmask(destination.family, entry.prefix);
            addresses |= Darwin::rtaNetmask;
        }
        if ((header.addrs & Darwin::rtaIfp) && haveInterface) {
            ok = ok && writer.link(index, interface);
            addresses |= Darwin::rtaIfp;
            Address source = resolved.source.family ? resolved.source : entry.source;
            if (source.family) {
                ok = ok && writer.address(source, index);
                addresses |= Darwin::rtaIfa;
            }
        }
        if (!ok)
            return Darwin::errnoNoBufs;

        header.msglen = writer.used();
        header.index = index;
        header.flags = flags;
        header.addrs = addresses;
        header.error = 0;
        header.rmx.mtu = entry.mtu ? entry.mtu : interface.mtu;
        std::memcpy(reply, &header, sizeof header);
        replyLength = writer.used();
        return 0;
    }

    void answer(int fd, int32_t sender, uint8_t* message, size_t length) {
        if (length < sizeof(Darwin::MessageHeader))
            return; // too short to be answered, as on macOS
        Darwin::MessageHeader header;
        std::memcpy(&header, message, sizeof header);
        // The kernel fills in the process that sent the message.
        header.pid = sender;
        std::memcpy(message, &header, sizeof header);

        int error = 0;
        std::array<uint8_t, maxMessage> reply;
        size_t replyLength = 0;
        if (header.msglen != length)
            error = Darwin::errnoInval;
        else if (header.version != Darwin::rtmVersion)
            error = Darwin::errnoProtoNoSupport;
        else if (header.type == Darwin::rtmGet || header.type == Darwin::rtmGetSilent) {
            if (header.type == Darwin::rtmGetSilent) {
                header.type = Darwin::rtmGet;
                std::memcpy(message, &header, sizeof header);
            }
            error = answerGet(message, length, reply.data(), replyLength);
        }
        else if (header.type == Darwin::rtmAdd || header.type == Darwin::rtmDelete ||
                 header.type == Darwin::rtmChange || header.type == Darwin::rtmLock)
            error = Darwin::errnoPerm;
        else
            error = Darwin::errnoOpNotSupp;

        const uint8_t* out = reply.data();
        if (error) {
            // A failed request comes back as it was written, with the error.
            header.error = error;
            std::memcpy(message, &header, sizeof header);
            out = message;
            replyLength = length;
        }
        // A reply that does not fit in the socket's buffer is dropped, as the
        // kernel drops routing messages for a full socket.
        send(fd, out, replyLength, MSG_DONTWAIT | MSG_NOSIGNAL);
    }

    // An open route socket. The server end is read both by the monitor and by
    // sync() on behalf of a guest thread, one at a time, so that the answers
    // keep the order of the messages.
    struct Socket {
        std::mutex lock;
        int32_t sender;
        uint64_t cookie = 0;
        std::shared_ptr<FD> serverEnd;
    };

    std::mutex registryLock;
    std::map<uint64_t, std::shared_ptr<Socket>> registry;

    int socketCookie(int fd, uint64_t& cookie) {
        socklen_t length = sizeof cookie;
        if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &length) < 0)
            return -errno;
        return length == sizeof cookie ? 0 : -EINVAL;
    }

    // Answers what is waiting on the server end. Returns false when the guest
    // end is gone.
    bool drain(Socket& socket) {
        std::lock_guard<std::mutex> guard(socket.lock);
        int fd = socket.serverEnd->fd();
        for (unsigned i = 0; i < batchSize; ++i) {
            std::array<uint8_t, maxMessage> message;
            ssize_t size = recv(fd, message.data(), message.size(), MSG_DONTWAIT | MSG_TRUNC);
            if (size < 0) {
                if (errno == EINTR)
                    continue;
                return true;
            }
            if (size == 0)
                return false;
            if (static_cast<size_t>(size) > message.size())
                continue; // longer than any routing message
            answer(fd, socket.sender, message.data(), size);
        }
        return true;
    }

    void forget(uint64_t cookie) {
        std::lock_guard<std::mutex> guard(registryLock);
        registry.erase(cookie);
    }

    void service(const std::shared_ptr<Monitor>& monitor, Monitor::Event events, const std::shared_ptr<Socket>& socket) {
        bool open = true;
        if (!!(events & Monitor::Event::Readable))
            open = drain(*socket);
        if (!open || !!(events & (Monitor::Event::HangUp | Monitor::Event::Error))) {
            forget(socket->cookie);
            Server::sharedInstance().removeMonitor(monitor);
        }
    }
}

int DarlingServer::RouteSocket::openSocket(FD& client, pid_t sender) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) < 0)
        return -errno;
    FD serverEnd(pair[0]);
    FD guestEnd(pair[1]);

    auto socket = std::make_shared<Socket>();
    socket->sender = sender;
    socket->serverEnd = std::make_shared<FD>(std::move(serverEnd));
    int status = socketCookie(guestEnd.fd(), socket->cookie);
    if (status < 0)
        return status;

    auto monitor = std::make_shared<Monitor>(socket->serverEnd,
        Monitor::Event::Readable | Monitor::Event::HangUp, false, false,
        [socket](std::shared_ptr<Monitor> descriptor, Monitor::Event ready) { service(descriptor, ready, socket); });
    {
        std::lock_guard<std::mutex> guard(registryLock);
        registry[socket->cookie] = socket;
    }
    try {
        Server::sharedInstance().addMonitor(monitor);
    } catch (const std::system_error& error) {
        forget(socket->cookie);
        return -error.code().value();
    }
    client = std::move(guestEnd);
    return 0;
}

int DarlingServer::RouteSocket::sync(int fd) {
    uint64_t cookie;
    if (socketCookie(fd, cookie) < 0)
        return -ENOTSOCK;
    std::shared_ptr<Socket> socket;
    {
        std::lock_guard<std::mutex> guard(registryLock);
        auto entry = registry.find(cookie);
        if (entry == registry.end())
            return -ENOTSOCK;
        socket = entry->second;
    }
    // A guest end that is gone is noticed by the monitor, which forgets it.
    drain(*socket);
    return 0;
}
