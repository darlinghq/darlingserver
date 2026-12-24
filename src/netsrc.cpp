/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/netsrc.hpp>
#include <darlingserver/route-lookup.hpp>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <sys/socket.h>

using namespace DarlingServer::RouteLookup;

// Request and reply layouts are those of the netsrc kernel control in the xnu
// sources (bsd/net/netsrc.h): version 1 and 2 requests, each answered with a
// reply of its version. Observed on macOS 26 and followed here:
// - a reply carries the source address, the interface index (version 2) and
//   the RFC 6724 label and precedence of the source and of the destination;
// - version 2 flags have NETSRC_FLAG_ROUTEABLE when a route exists and
//   NETSRC_FLAG_DIRECT when it does not go through a gateway; version 1 has
//   only IPv6 address flags;
// - when there is no route (for instance with an interface scope that cannot
//   reach the destination), the source and flags are empty but the
//   destination's label and precedence are still given;
// - a malformed request (unknown version or address family, short message)
//   gets no reply. On macOS the send fails with EINVAL; here the send itself
//   succeeds because the request is answered asynchronously.
// Not given: the IPv6 address flags (temporary, secured, ...) of the source
// and the connection statistics (minimum RTT, attempts, successes), which are
// left 0.

namespace {
    namespace Darwin {
        constexpr uint8_t afInet = 2;
        constexpr uint8_t afInet6 = 30;
        constexpr uint32_t version1 = 1;
        constexpr uint32_t version2 = 2;
        constexpr uint32_t flagRouteable = 0x20;
        constexpr uint32_t flagDirect = 0x40;

        struct SockaddrIn46 {
            uint8_t len, family;
            uint16_t port;
            uint8_t rest[24]; // sin_addr, or sin6_flowinfo + sin6_addr + sin6_scope_id
        };
        static_assert(sizeof(SockaddrIn46) == 28);

        struct Request {
            uint32_t version;
            uint32_t scope;
            SockaddrIn46 destination;
        };
        static_assert(sizeof(Request) == 36);

        struct ReplyV1 {
            SockaddrIn46 source;
            uint16_t flags, label, precedence, destinationLabel, destinationPrecedence, unused;
        };
        static_assert(sizeof(ReplyV1) == 40);

        struct ReplyV2 {
            SockaddrIn46 source;
            uint32_t minimumRtt, connectionAttempts, connectionSuccesses;
            uint32_t flags;
            uint16_t label, precedence, destinationLabel, destinationPrecedence, interface, unused;
        };
        static_assert(sizeof(ReplyV2) == 56);
    }

    struct Policy {
        uint8_t prefix[16];
        unsigned length;
        uint16_t precedence;
        uint16_t label;
    };

    // The default policy table of RFC 6724, section 2.1.
    const Policy policies[] = {
        { {0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1}, 128, 50, 0 },
        { {}, 0, 40, 1 },
        { {0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 0,0,0,0}, 96, 35, 4 },
        { {0x20,0x02}, 16, 30, 2 },
        { {0x20,0x01,0,0}, 32, 5, 5 },
        { {0xfc}, 7, 3, 13 },
        { {}, 96, 1, 3 },
        { {0xfe,0xc0}, 10, 1, 11 },
        { {0x3f,0xfe}, 16, 1, 12 },
    };

    bool matches(const uint8_t* address, const Policy& policy) {
        for (unsigned bit = 0; bit < policy.length; ++bit) {
            uint8_t mask = 0x80 >> (bit % 8);
            if ((address[bit / 8] & mask) != (policy.prefix[bit / 8] & mask))
                return false;
        }
        return true;
    }

    // An IPv4 address is looked up as its IPv4-mapped IPv6 address.
    const Policy& policyFor(const Address& address) {
        uint8_t v6[16] = {};
        if (address.family == AF_INET) {
            v6[10] = v6[11] = 0xff;
            std::memcpy(v6 + 12, address.bytes, 4);
        } else {
            std::memcpy(v6, address.bytes, 16);
        }
        const Policy* best = &policies[1];
        for (const auto& policy : policies) {
            if (policy.length >= best->length && matches(v6, policy))
                best = &policy;
        }
        return *best;
    }

    void writeAddress(Darwin::SockaddrIn46& out, const Address& address) {
        std::memset(&out, 0, sizeof out);
        if (address.family == AF_INET) {
            out.len = 16;
            out.family = Darwin::afInet;
            std::memcpy(out.rest, address.bytes, 4);
        } else if (address.family == AF_INET6) {
            out.len = 28;
            out.family = Darwin::afInet6;
            std::memcpy(out.rest + 4, address.bytes, 16);
        }
    }

    bool readAddress(const Darwin::SockaddrIn46& in, Address& address) {
        if (in.family == Darwin::afInet && in.len >= 8) {
            address.family = AF_INET;
            std::memcpy(address.bytes, in.rest, 4);
            return true;
        }
        if (in.family == Darwin::afInet6 && in.len >= 24) {
            address.family = AF_INET6;
            std::memcpy(address.bytes, in.rest + 4, 16);
            if (address.linkLocal())
                address.bytes[2] = address.bytes[3] = 0; // an embedded zone is not part of the address
            return true;
        }
        return false;
    }

    void answer(int fd, const Darwin::Request& request) {
        Address destination;
        if ((request.version != Darwin::version1 && request.version != Darwin::version2) ||
                !readAddress(request.destination, destination))
            return;

        // A link-local destination without a scope uses its zone, if it has one.
        unsigned scope = request.scope;
        if (!scope && destination.family == AF_INET6 && request.destination.family == Darwin::afInet6) {
            uint32_t zone;
            std::memcpy(&zone, request.destination.rest + 20, sizeof zone);
            if (destination.linkLocal())
                scope = zone;
        }

        const Policy& destinationPolicy = policyFor(destination);
        Route resolved, entry;
        bool routeable = lookup(destination, scope, false, resolved) == 0 &&
            lookup(destination, scope, true, entry) == 0;
        const Policy* sourcePolicy = routeable && resolved.source.family ? &policyFor(resolved.source) : nullptr;

        if (request.version == Darwin::version1) {
            Darwin::ReplyV1 reply = {};
            if (routeable)
                writeAddress(reply.source, resolved.source);
            if (sourcePolicy) {
                reply.label = sourcePolicy->label;
                reply.precedence = sourcePolicy->precedence;
            }
            reply.destinationLabel = destinationPolicy.label;
            reply.destinationPrecedence = destinationPolicy.precedence;
            send(fd, &reply, sizeof reply, MSG_DONTWAIT | MSG_NOSIGNAL);
            return;
        }

        Darwin::ReplyV2 reply = {};
        if (routeable) {
            writeAddress(reply.source, resolved.source);
            reply.flags = Darwin::flagRouteable;
            if (!entry.gateway.family)
                reply.flags |= Darwin::flagDirect;
            reply.interface = resolved.interface;
        }
        if (sourcePolicy) {
            reply.label = sourcePolicy->label;
            reply.precedence = sourcePolicy->precedence;
        }
        reply.destinationLabel = destinationPolicy.label;
        reply.destinationPrecedence = destinationPolicy.precedence;
        send(fd, &reply, sizeof reply, MSG_DONTWAIT | MSG_NOSIGNAL);
    }
}

bool DarlingServer::NetSource::serve(int fd) {
    constexpr unsigned batchSize = 32;
    for (unsigned i = 0; i < batchSize; ++i) {
        uint8_t message[256];
        ssize_t size = recv(fd, message, sizeof message, MSG_DONTWAIT | MSG_TRUNC);
        if (size < 0)
            return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
        if (size == 0)
            return false;
        if (static_cast<size_t>(size) < sizeof(Darwin::Request) || static_cast<size_t>(size) > sizeof message)
            continue;
        Darwin::Request request;
        std::memcpy(&request, message, sizeof request);
        answer(fd, request);
    }
    return true;
}
