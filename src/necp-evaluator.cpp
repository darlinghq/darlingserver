/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/necp-evaluator.hpp>

#include <algorithm>
#include <cstring>
#include <arpa/inet.h>
#include <sys/socket.h>

// Layouts and type numbers are those of bsd/net/necp.h in the xnu sources.
// Which result TLVs appear, and in which order, follows the kernel's client
// result update (bsd/net/necp_client.c) and was checked against macOS 26.7
// (black-box: necp_client_action from a test program; see
// darling/tests/necp-client.c in darling-xnu).
//
// What the kernel has and this does not: policies installed through NECP
// sessions (none are enforced), network agents and nexus flows (no agents
// exist here, so results carry no NETAGENT TLVs and interface options only for
// multipath clients), link-quality and throughput estimates (a usable link
// reports "good"), and the time since an interface last changed state.

namespace DarlingServer::Necp {
    namespace {
        namespace Parameter {
            constexpr uint8_t boundInterface = 9;
            constexpr uint8_t localAddress = 12;
            constexpr uint8_t remoteAddress = 13;
            constexpr uint8_t prohibitInterface = 100;
            constexpr uint8_t prohibitIfType = 101;
            constexpr uint8_t requireIfType = 111;
            constexpr uint8_t remoteEndpoint = 201;
            constexpr uint8_t flags = 250;
        }

        constexpr size_t tlvHeaderSize = 5;   // struct necp_tlv_header (packed)
        constexpr size_t interfaceNameSize = 24; // IFXNAMSIZ
        constexpr size_t endpointSize = 28;   // struct necp_client_endpoint
        constexpr size_t conditionAddressSize = 29; // struct necp_policy_condition_addr

        constexpr uint8_t darwinInet = 2;
        constexpr uint8_t darwinInet6 = 30;

        constexpr uint32_t policyNone = 0;
        constexpr uint32_t policyPass = 1;
        constexpr uint32_t policySocketScoped = 12;

        constexpr int8_t linkQualityGood = 100; // IFNET_LQM_THRESH_GOOD
        constexpr uint32_t trafficClassBackgroundSystem = 100; // SO_TC_BK_SYS

        // Reads a Darwin sockaddr_in or sockaddr_in6 whose length matches its
        // family (as the kernel's address validity check requires).
        bool readSockaddr(const uint8_t* data, size_t length, Address& address, uint32_t* scope) {
            if (length < 2)
                return false;
            if (data[1] == darwinInet && data[0] == 16 && length >= 16) {
                address = Address{};
                address.family = AF_INET;
                std::memcpy(address.bytes, data + 4, 4);
                return true;
            }
            if (data[1] == darwinInet6 && data[0] == 28 && length >= 28) {
                address = Address{};
                address.family = AF_INET6;
                std::memcpy(address.bytes, data + 8, 16);
                if (scope)
                    std::memcpy(scope, data + 24, 4);
                return true;
            }
            return false;
        }

        std::string readString(const uint8_t* data, size_t length) {
            return std::string(reinterpret_cast<const char*>(data), strnlen(reinterpret_cast<const char*>(data), length));
        }

        bool unspecified(const Address& address) {
            if (!address.family)
                return true;
            for (size_t index = 0; index < address.size(); ++index) {
                if (address.bytes[index])
                    return false;
            }
            return true;
        }

        bool isLoopbackAddress(const Address& address) {
            if (address.family == AF_INET)
                return address.bytes[0] == 127;
            if (address.family == AF_INET6) {
                static const uint8_t loopback[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
                return std::memcmp(address.bytes, loopback, 16) == 0;
            }
            return false;
        }

        bool sameAddress(const Address& a, const Address& b) {
            return a.family && a.family == b.family && std::memcmp(a.bytes, b.bytes, a.size()) == 0;
        }

        bool hasAddress(const InterfaceInfo& interface, const Address& address) {
            for (const auto& entry : interface.addresses) {
                if (sameAddress(entry.address, address))
                    return true;
            }
            return false;
        }

        class Writer {
        public:
            std::vector<uint8_t> data;

            void tlv(uint8_t type, const void* value, uint32_t length) {
                size_t offset = data.size();
                data.resize(offset + tlvHeaderSize + length);
                data[offset] = type;
                std::memcpy(&data[offset + 1], &length, sizeof length);
                if (length)
                    std::memcpy(&data[offset + tlvHeaderSize], value, length);
            }

            void u32(uint8_t type, uint32_t value) { tlv(type, &value, sizeof value); }
        };

        // A struct necp_client_endpoint holding a Darwin sockaddr.
        std::array<uint8_t, endpointSize> endpoint(const Address& address, unsigned interface) {
            std::array<uint8_t, endpointSize> result = {};
            if (address.family == AF_INET) {
                result[0] = 16;
                result[1] = darwinInet;
                std::memcpy(&result[4], address.bytes, 4);
            } else {
                result[0] = 28;
                result[1] = darwinInet6;
                std::memcpy(&result[8], address.bytes, 16);
                if (address.linkLocal()) {
                    uint32_t scope = interface;
                    std::memcpy(&result[24], &scope, 4);
                }
            }
            return result;
        }

        bool typeProhibited(const Parameters& parameters, const InterfaceInfo& interface) {
            for (uint8_t type : parameters.prohibitedTypes) {
                if (interface.functionalType == type)
                    return true;
            }
            for (const auto& name : parameters.prohibitedInterfaces) {
                if (interface.name == name)
                    return true;
            }
            return false;
        }

        bool matches(const Parameters& parameters, const InterfaceInfo& interface) {
            if (!interface.up || typeProhibited(parameters, interface))
                return false;
            return !parameters.hasRequiredType || interface.functionalType == parameters.requiredType;
        }

        // The interface a client is limited to: its bound interface, or the
        // first usable interface that meets its interface requirements.
        // Returns false if there are requirements no interface meets.
        bool chooseInterface(const Parameters& parameters, const NetworkView& network, unsigned& scope) {
            scope = 0;
            if (!parameters.boundInterface.empty()) {
                // A name that matches no interface leaves the client unscoped.
                if (auto interface = network.interface(parameters.boundInterface))
                    scope = interface->index;
                return true;
            }
            bool restricted = parameters.hasRequiredType || !parameters.prohibitedTypes.empty() ||
                !parameters.prohibitedInterfaces.empty();
            if (!restricted)
                return true;

            auto ordered = network.orderedInterfaces();
            if (!parameters.hasRequiredType && (ordered.empty() || matches(parameters, *ordered.front())))
                return true; // only prohibitions, and the primary interface is allowed
            for (auto interface : ordered) {
                if (matches(parameters, *interface)) {
                    scope = interface->index;
                    return true;
                }
            }
            if (parameters.hasRequiredType) {
                // Interfaces without a default route can still be required
                // (for instance for local traffic) if they have addresses.
                for (const auto& interface : network.interfaces()) {
                    if (!interface.addresses.empty() && matches(parameters, interface)) {
                        scope = interface.index;
                        return true;
                    }
                }
            }
            return false;
        }
    }

    const InterfaceInfo* NetworkView::interface(unsigned index) const {
        for (const auto& entry : interfaces()) {
            if (entry.index == index)
                return &entry;
        }
        return nullptr;
    }

    const InterfaceInfo* NetworkView::interface(const std::string& name) const {
        for (const auto& entry : interfaces()) {
            if (entry.name == name)
                return &entry;
        }
        return nullptr;
    }

    std::vector<const InterfaceInfo*> NetworkView::orderedInterfaces() const {
        std::vector<const InterfaceInfo*> result;
        RouteInfo primary;
        Address any4, any6;
        any4.family = AF_INET;
        any6.family = AF_INET6;
        unsigned first = 0;
        if (route(any4, 0, primary) || route(any6, 0, primary))
            first = primary.interface;
        for (const auto& entry : interfaces()) {
            RouteInfo scoped;
            if (!entry.up || entry.loopback)
                continue;
            if (!route(any4, entry.index, scoped) && !route(any6, entry.index, scoped))
                continue;
            if (entry.index == first)
                result.insert(result.begin(), &entry);
            else
                result.push_back(&entry);
        }
        return result;
    }

    bool parseParameters(const uint8_t* data, size_t length, Parameters& parsed) {
        parsed = Parameters{};
        size_t offset = 0;
        while (offset + tlvHeaderSize <= length) {
            uint8_t type = data[offset];
            uint32_t size;
            std::memcpy(&size, data + offset + 1, sizeof size);
            if (size > length - offset - tlvHeaderSize)
                return false;
            const uint8_t* value = data + offset + tlvHeaderSize;
            switch (type) {
                case Parameter::boundInterface:
                    if (size > 0 && size <= interfaceNameSize)
                        parsed.boundInterface = readString(value, size);
                    break;
                case Parameter::prohibitInterface:
                    if (size > 0 && size <= interfaceNameSize)
                        parsed.prohibitedInterfaces.push_back(readString(value, size));
                    break;
                case Parameter::prohibitIfType:
                    if (size >= 1)
                        parsed.prohibitedTypes.push_back(value[0]);
                    break;
                case Parameter::requireIfType:
                    if (size >= 1 && value[0] != functionalUnknown) {
                        parsed.hasRequiredType = true;
                        parsed.requiredType = value[0];
                    }
                    break;
                case Parameter::remoteAddress:
                    if (size >= conditionAddressSize)
                        readSockaddr(value + 1, size - 1, parsed.remoteAddress, &parsed.remoteScope);
                    break;
                case Parameter::localAddress:
                    if (size >= conditionAddressSize)
                        readSockaddr(value + 1, size - 1, parsed.localAddress, nullptr);
                    break;
                case Parameter::remoteEndpoint:
                    if (size >= endpointSize)
                        readSockaddr(value, size, parsed.remoteEndpoint, nullptr);
                    break;
                case Parameter::flags:
                    if (size >= sizeof(uint32_t))
                        std::memcpy(&parsed.flags, value, sizeof(uint32_t));
                    break;
            }
            offset += tlvHeaderSize + size;
        }
        return true;
    }

    std::vector<uint8_t> evaluate(const ClientID& client, const Parameters& parameters,
            const NetworkView& network, uint32_t openFlags) {
        Writer writer;
        const bool listener = parameters.flags & Flags::listener;

        unsigned scope = 0;
        if (!chooseInterface(parameters, network, scope)) {
            // No interface meets the client's requirements: an empty result.
            writer.u32(Result::flags, 0);
            writer.tlv(Result::clientID, client.data(), client.size());
            writer.u32(Result::policyResult, policyNone);
            return std::move(writer.data);
        }

        const InterfaceInfo* loopbackInterface = nullptr;
        for (const auto& entry : network.interfaces()) {
            if (entry.loopback) {
                loopbackInterface = &entry;
                break;
            }
        }
        const InterfaceInfo* scopeInterface = scope ? network.interface(scope) : nullptr;

        uint32_t flags = 0;
        unsigned routed = 0;
        bool haveRoute = false;
        RouteInfo route;

        bool loopbackBypass = (scopeInterface && scopeInterface->loopback) ||
            isLoopbackAddress(parameters.remoteAddress) || isLoopbackAddress(parameters.localAddress);
        if (loopbackBypass) {
            // Traffic that stays on this host does not consult the routing
            // table: it goes over the loopback interface (or the interface
            // the client is bound to).
            routed = scope ? scope : (loopbackInterface ? loopbackInterface->index : 0);
            if (routed)
                flags |= ResultFlags::isLocal | ResultFlags::isDirect;
        } else {
            if (!unspecified(parameters.localAddress) && listener) {
                routed = scope;
            } else {
                Address destination = parameters.remoteAddress;
                bool noRemote = unspecified(destination);
                if (noRemote) {
                    int family = destination.family ? destination.family : AF_INET;
                    destination = Address{};
                    destination.family = family;
                }
                unsigned lookupScope = scope;
                if (!lookupScope && destination.family == AF_INET6 && parameters.remoteScope)
                    lookupScope = parameters.remoteScope;
                haveRoute = network.route(destination, lookupScope, route);
                if (!haveRoute && noRemote && !parameters.remoteAddress.family) {
                    destination = Address{};
                    destination.family = AF_INET6;
                    haveRoute = network.route(destination, lookupScope, route);
                }
                if (haveRoute)
                    routed = route.interface;
            }

            // A local address the routed interface does not have makes the
            // path unusable.
            if (routed && !unspecified(parameters.localAddress)) {
                auto interface = network.interface(routed);
                if (!interface || (!interface->loopback && !hasAddress(*interface, parameters.localAddress))) {
                    routed = 0;
                    haveRoute = false;
                }
            }

            if (!listener && haveRoute) {
                bool local = route.local;
                if (!local && routed && !unspecified(parameters.remoteAddress)) {
                    auto interface = network.interface(routed);
                    if ((interface && hasAddress(*interface, parameters.remoteAddress)) ||
                            (loopbackInterface && hasAddress(*loopbackInterface, parameters.remoteAddress)))
                        local = true;
                }
                if (local) {
                    flags |= ResultFlags::isLocal | ResultFlags::isDirect;
                } else if (route.gateway.family) {
                    flags |= ResultFlags::isGlobalInternet;
                } else {
                    auto interface = network.interface(route.interface);
                    if (interface && !interface->pointToPoint)
                        flags |= ResultFlags::isDirect;
                }
            }
        }

        // Default routes of each family through the routed interface.
        Address v4Gateway, v6Gateway;
        if (!loopbackBypass) {
            Address any;
            RouteInfo defaultRoute;
            any.family = AF_INET;
            if (network.route(any, routed, defaultRoute)) {
                flags |= ResultFlags::hasIPv4;
                v4Gateway = defaultRoute.gateway.family == AF_INET ? defaultRoute.gateway : Address{};
            }
            any = Address{};
            any.family = AF_INET6;
            if (network.route(any, routed, defaultRoute)) {
                flags |= ResultFlags::hasIPv6;
                v6Gateway = defaultRoute.gateway.family == AF_INET6 ? defaultRoute.gateway : Address{};
            }
        }

        if (listener || routed)
            flags |= ResultFlags::satisfied;

        // Loopback traffic passes without policy evaluation; a client whose
        // bound interface is the routed one is scoped to it.
        uint32_t policy = loopbackBypass && routed ? policyPass : policyNone;
        if (routed && scope == routed)
            policy = policySocketScoped;

        writer.u32(Result::flags, flags);
        writer.tlv(Result::clientID, client.data(), client.size());
        writer.u32(Result::policyResult, policy);
        if (policy == policySocketScoped)
            writer.u32(Result::policyResultParameter, routed);
        if (routed)
            writer.u32(Result::interfaceIndex, routed);
        if (openFlags & openFlagBackground)
            writer.u32(Result::effectiveTrafficClass, trafficClassBackgroundSystem);

        const InterfaceInfo* direct = routed ? network.interface(routed) : scopeInterface;
        if (haveRoute && routed) {
            unsigned mtu = route.mtu;
            if (!mtu && direct)
                mtu = direct->mtu;
            if (mtu)
                writer.u32(Result::effectiveMTU, mtu);
            if (direct) {
                int8_t quality = linkQualityGood;
                writer.tlv(Result::linkQuality, &quality, sizeof quality);
            }
        }

        // With a remote address, only the gateway of the family the route
        // uses is reported.
        bool hasRemote = !unspecified(parameters.remoteAddress) || !unspecified(parameters.remoteEndpoint);
        bool writeV4 = v4Gateway.family != 0;
        bool writeV6 = v6Gateway.family != 0;
        if (hasRemote && haveRoute && route.gateway.family == AF_INET)
            writeV6 = false;
        else if (hasRemote && haveRoute && route.gateway.family == AF_INET6)
            writeV4 = false;
        if (writeV4) {
            auto value = endpoint(v4Gateway, routed);
            writer.tlv(Result::gateway, value.data(), value.size());
        }
        if (writeV6) {
            auto value = endpoint(v6Gateway, routed);
            writer.tlv(Result::gateway, value.data(), value.size());
        }

        if (direct) {
            uint32_t value[2] = { direct->generation, direct->index }; // struct necp_client_result_interface
            writer.tlv(Result::interface, value, sizeof value);
        }

        if ((parameters.flags & Flags::multipath) && !(parameters.flags & Flags::browse)) {
            // struct necp_client_interface_option, without a nexus agent
            auto option = [&](const InterfaceInfo& interface) {
                uint8_t value[24] = {};
                std::memcpy(value, &interface.index, 4);
                std::memcpy(value + 4, &interface.generation, 4);
                writer.tlv(Result::interfaceOption, value, sizeof value);
            };
            if (direct)
                option(*direct);
            for (auto interface : network.orderedInterfaces()) {
                if (interface != direct && matches(parameters, *interface))
                    option(*interface);
            }
        }

        return std::move(writer.data);
    }

    void interfaceDetails(const NetworkView& network, unsigned index, uint8_t (&details)[interfaceDetailsSize]) {
        std::memset(details, 0, sizeof details);
        auto interface = network.interface(index);
        if (!interface)
            return; // an unknown index gives empty details, as on macOS

        constexpr uint32_t flagHasNetmask = 0x80;
        constexpr uint32_t flagHasBroadcast = 0x100;
        constexpr uint32_t flagSupportsMulticast = 0x200;
        constexpr uint32_t flagIPv4Routable = 0x1000;
        constexpr uint32_t flagIPv6Routable = 0x2000;

        // name[24], index, generation, functional_type, delegate_index,
        // flags, mtu, two struct necp_interface_signature (21 bytes each),
        // ipv4_netmask (at 92), ipv4_broadcast (at 96), then TSO, checksum,
        // radio and L4S fields, left 0.
        std::memcpy(details, interface->name.data(), std::min(interface->name.size(), interfaceNameSize - 1));
        uint32_t flags = 0;
        if (interface->multicast)
            flags |= flagSupportsMulticast;
        Address any;
        RouteInfo route;
        any.family = AF_INET;
        if (network.route(any, index, route))
            flags |= flagIPv4Routable;
        any = Address{};
        any.family = AF_INET6;
        if (network.route(any, index, route))
            flags |= flagIPv6Routable;

        uint32_t netmask = 0, broadcast = 0;
        for (const auto& entry : interface->addresses) {
            if (entry.address.family != AF_INET)
                continue;
            flags |= flagHasNetmask;
            uint32_t host = entry.prefix ? ~uint32_t(0) << (32 - std::min(entry.prefix, 32u)) : 0;
            netmask = htonl(host);
            if (interface->broadcast && entry.broadcast.family == AF_INET) {
                flags |= flagHasBroadcast;
                std::memcpy(&broadcast, entry.broadcast.bytes, 4);
            }
        }

        uint32_t fields[6] = { interface->index, interface->generation, interface->functionalType, 0, flags, interface->mtu };
        std::memcpy(details + 24, fields, sizeof fields);
        std::memcpy(details + 92, &netmask, 4);
        std::memcpy(details + 96, &broadcast, 4);
    }
}
