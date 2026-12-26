/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#pragma once

#include <cstddef>
#include <cstdint>
#include <net/if.h>
#include <sys/socket.h>

// Routing table queries for the guest's routing interfaces (PF_ROUTE sockets
// and the source-address kernel control), answered from the Linux routing
// table through rtnetlink.
namespace DarlingServer::RouteLookup {
    struct Address {
        uint8_t family = 0; // Linux AF_INET or AF_INET6, 0 if absent
        uint8_t bytes[16] = {};
        size_t size() const { return family == AF_INET ? 4 : 16; }
        bool linkLocal() const { return family == AF_INET6 && bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80; }
    };

    struct Route {
        Address destination; // network of the route (with `entry`) or the destination
        unsigned prefix = 0;
        Address gateway;
        Address source;      // preferred source address, if the kernel chose one
        unsigned type = 0;   // RTN_*
        unsigned protocol = 0; // RTPROT_*
        unsigned interface = 0;
        unsigned mtu = 0;
    };

    // Asks which route a packet to `destination` takes, limited to interface
    // `scope` if it is not 0. With `entry`, the answer describes the table
    // entry that matched (its prefix and gateway), otherwise the route
    // resolved for this destination (including the source address).
    // Returns 0 or a negative Linux errno.
    int lookup(const Address& destination, unsigned scope, bool entry, Route& route);

    struct Interface {
        char name[IFNAMSIZ] = {};
        unsigned short hardwareType = 0; // ARPHRD_*
        uint8_t hardware[6] = {};
        uint8_t hardwareLength = 0;
        unsigned mtu = 0;
    };

    bool describeInterface(unsigned index, Interface& interface);
}
