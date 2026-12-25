/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#pragma once

#include <darlingserver/route-lookup.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// Evaluation of NECP client parameters (the necp_client_action(2) parameter
// TLVs of the xnu sources, bsd/net/necp.h) against a view of the network, and
// the result TLVs and interface details the kernel hands back. This part does
// not touch the system: the network is described by a NetworkView, so that it
// can be tested with any interfaces and routes.
namespace DarlingServer::Necp {
    using Address = RouteLookup::Address;
    using ClientID = std::array<uint8_t, 16>;

    // IFRTYPE_FUNCTIONAL_* of <net/if.h>
    enum FunctionalType : uint32_t {
        functionalUnknown = 0,
        functionalLoopback = 1,
        functionalWired = 2,
        functionalWifiInfra = 3,
        functionalCellular = 5,
    };

    struct InterfaceAddress {
        Address address;
        unsigned prefix = 0;
        Address broadcast; // IPv4 only, family 0 if none
    };

    struct InterfaceInfo {
        unsigned index = 0;
        std::string name;
        bool up = false;        // IFF_UP and IFF_RUNNING
        bool loopback = false;
        bool pointToPoint = false;
        bool broadcast = false;
        bool multicast = false;
        uint32_t functionalType = functionalUnknown;
        unsigned mtu = 0;
        uint32_t generation = 0;
        std::vector<InterfaceAddress> addresses;
    };

    struct RouteInfo {
        unsigned interface = 0;
        Address gateway;  // family 0 for a direct route
        unsigned mtu = 0; // 0: the interface's
        bool local = false; // the destination is an address of this host
    };

    class NetworkView {
    public:
        virtual ~NetworkView() = default;
        // Interfaces in index order.
        virtual const std::vector<InterfaceInfo>& interfaces() const = 0;
        // The route a packet to `destination` takes, limited to interface
        // `scope` unless it is 0. An unspecified destination asks for the
        // default route of its family.
        virtual bool route(const Address& destination, unsigned scope, RouteInfo& route) const = 0;

        const InterfaceInfo* interface(unsigned index) const;
        const InterfaceInfo* interface(const std::string& name) const;
        // Interfaces with a default route first (ordered by preference), as
        // the kernel's ordered interface list.
        std::vector<const InterfaceInfo*> orderedInterfaces() const;
    };

    namespace Flags {
        // NECP_CLIENT_PARAMETER_FLAG_*
        constexpr uint32_t multipath = 0x1;
        constexpr uint32_t browse = 0x2;
        constexpr uint32_t prohibitExpensive = 0x4;
        constexpr uint32_t listener = 0x8;
        constexpr uint32_t prohibitConstrained = 0x1000;
    }

    struct Parameters {
        std::string boundInterface;   // NECP_CLIENT_PARAMETER_BOUND_INTERFACE
        bool hasRequiredType = false;
        uint8_t requiredType = 0;
        std::vector<uint8_t> prohibitedTypes;
        std::vector<std::string> prohibitedInterfaces;
        Address remoteAddress;        // NECP_CLIENT_PARAMETER_REMOTE_ADDRESS
        uint32_t remoteScope = 0;
        Address remoteEndpoint;       // an address in NECP_CLIENT_PARAMETER_REMOTE_ENDPOINT
        Address localAddress;         // NECP_CLIENT_PARAMETER_LOCAL_ADDRESS
        uint32_t flags = 0;
    };

    // Reads the parameter TLVs; returns false if they do not form a valid
    // TLV sequence.
    bool parseParameters(const uint8_t* parameters, size_t length, Parameters& parsed);

    // NECP_OPEN_FLAG_BACKGROUND
    constexpr uint32_t openFlagBackground = 0x2;

    // The result TLVs of a client (what NECP_CLIENT_ACTION_COPY_RESULT
    // returns) for these parameters on this network.
    std::vector<uint8_t> evaluate(const ClientID& client, const Parameters& parameters,
        const NetworkView& network, uint32_t openFlags);

    // struct necp_interface_details of the macOS 26 kernel.
    constexpr size_t interfaceDetailsSize = 116;
    void interfaceDetails(const NetworkView& network, unsigned index, uint8_t (&details)[interfaceDetailsSize]);

    // Result TLV types used by tests and callers.
    namespace Result {
        constexpr uint8_t clientID = 1;
        constexpr uint8_t policyResult = 2;
        constexpr uint8_t policyResultParameter = 3;
        constexpr uint8_t interfaceIndex = 5;
        constexpr uint8_t flags = 7;
        constexpr uint8_t interface = 8;
        constexpr uint8_t interfaceOption = 9;
        constexpr uint8_t effectiveMTU = 10;
        constexpr uint8_t effectiveTrafficClass = 210;
        constexpr uint8_t gateway = 212;
        constexpr uint8_t linkQuality = 218;
    }

    namespace ResultFlags {
        constexpr uint32_t isLocal = 0x1;
        constexpr uint32_t isDirect = 0x2;
        constexpr uint32_t hasIPv4 = 0x4;
        constexpr uint32_t hasIPv6 = 0x8;
        constexpr uint32_t satisfied = 0x20;
        constexpr uint32_t isGlobalInternet = 0x100000;
    }
}
