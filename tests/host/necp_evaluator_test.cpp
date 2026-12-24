/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
// NECP client evaluation (src/necp-evaluator.cpp) on a made-up network: which
// result TLVs a client gets, in which order, and how the result changes when
// the interface carrying the default route goes down. The expected results
// follow what macOS 26.7 returns for the same parameters (black-box, see
// darling/tests/necp-client.c in darling-xnu).
#include <darlingserver/necp-evaluator.hpp>

#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <vector>

using namespace DarlingServer::Necp;

namespace {
    int failures = 0;

    void check(bool condition, const char* what) {
        if (!condition) {
            std::printf("FAIL: %s\n", what);
            failures++;
        }
    }

    Address v4(const char* text) {
        Address address;
        address.family = AF_INET;
        inet_pton(AF_INET, text, address.bytes);
        return address;
    }

    Address v6(const char* text) {
        Address address;
        address.family = AF_INET6;
        inet_pton(AF_INET6, text, address.bytes);
        return address;
    }

    bool isUnspecified(const Address& address) {
        for (size_t index = 0; index < address.size(); ++index) {
            if (address.bytes[index])
                return false;
        }
        return true;
    }

    // lo (1) and a wired eth0 (2) with 192.168.1.10/24, an IPv4 default route
    // through 192.168.1.1 and an IPv6 default route through fe80::1.
    class FakeNetwork : public NetworkView {
    public:
        std::vector<InterfaceInfo> list;
        bool ethernetUp = true;

        FakeNetwork() {
            InterfaceInfo lo;
            lo.index = 1;
            lo.name = "lo";
            lo.up = true;
            lo.loopback = true;
            lo.multicast = false;
            lo.functionalType = functionalLoopback;
            lo.mtu = 65536;
            lo.generation = 1;
            lo.addresses.push_back({ v4("127.0.0.1"), 8, {} });
            lo.addresses.push_back({ v6("::1"), 128, {} });
            list.push_back(lo);

            InterfaceInfo eth;
            eth.index = 2;
            eth.name = "eth0";
            eth.up = true;
            eth.broadcast = true;
            eth.multicast = true;
            eth.functionalType = functionalWired;
            eth.mtu = 1500;
            eth.generation = 2;
            eth.addresses.push_back({ v4("192.168.1.10"), 24, v4("192.168.1.255") });
            eth.addresses.push_back({ v6("fe80::10"), 64, {} });
            list.push_back(eth);
        }

        void setEthernet(bool up) {
            ethernetUp = up;
            list[1].up = up;
            list[1].generation++;
        }

        const std::vector<InterfaceInfo>& interfaces() const override { return list; }

        bool route(const Address& destination, unsigned scope, RouteInfo& route) const override {
            route = RouteInfo{};
            if (destination.family == AF_INET && destination.bytes[0] == 127) {
                if (scope && scope != 1)
                    return false;
                route.interface = 1;
                route.local = true;
                return true;
            }
            if (destination.family == AF_INET6 && std::memcmp(destination.bytes, v6("::1").bytes, 16) == 0) {
                if (scope && scope != 1)
                    return false;
                route.interface = 1;
                route.local = true;
                return true;
            }
            if (!ethernetUp || (scope && scope != 2))
                return false;
            route.interface = 2;
            if (isUnspecified(destination)) {
                route.gateway = destination.family == AF_INET ? v4("192.168.1.1") : v6("fe80::1");
                return true;
            }
            if (destination.family == AF_INET && std::memcmp(destination.bytes, v4("192.168.1.10").bytes, 4) == 0) {
                route.interface = 1;
                route.local = true;
                return true;
            }
            if (destination.family == AF_INET && std::memcmp(destination.bytes, v4("192.168.1.0").bytes, 3) == 0)
                return true; // on-link
            route.gateway = destination.family == AF_INET ? v4("192.168.1.1") : v6("fe80::1");
            return true;
        }
    };

    struct TLV {
        uint8_t type;
        std::vector<uint8_t> value;
        uint32_t u32() const {
            uint32_t result = 0;
            std::memcpy(&result, value.data(), std::min<size_t>(value.size(), 4));
            return result;
        }
    };

    std::vector<TLV> split(const std::vector<uint8_t>& data) {
        std::vector<TLV> result;
        size_t offset = 0;
        while (offset + 5 <= data.size()) {
            uint32_t length;
            std::memcpy(&length, &data[offset + 1], 4);
            if (offset + 5 + length > data.size()) {
                check(false, "result TLVs are well formed");
                break;
            }
            result.push_back({ data[offset], std::vector<uint8_t>(data.begin() + offset + 5, data.begin() + offset + 5 + length) });
            offset += 5 + length;
        }
        check(offset == data.size(), "result has no trailing bytes");
        return result;
    }

    std::vector<uint8_t> types(const std::vector<TLV>& list) {
        std::vector<uint8_t> result;
        for (const auto& entry : list)
            result.push_back(entry.type);
        return result;
    }

    void tlv(std::vector<uint8_t>& out, uint8_t type, const void* value, uint32_t length) {
        out.push_back(type);
        out.insert(out.end(), reinterpret_cast<uint8_t*>(&length), reinterpret_cast<uint8_t*>(&length) + 4);
        out.insert(out.end(), static_cast<const uint8_t*>(value), static_cast<const uint8_t*>(value) + length);
    }

    std::vector<TLV> run(const FakeNetwork& network, const std::vector<uint8_t>& raw, uint32_t openFlags = 0) {
        Parameters parameters;
        check(parseParameters(raw.data(), raw.size(), parameters), "parameters parse");
        ClientID id = {};
        id[0] = 0x42;
        return split(evaluate(id, parameters, network, openFlags));
    }

    std::vector<uint8_t> flagsParameter(uint32_t flags) {
        std::vector<uint8_t> raw;
        tlv(raw, 250, &flags, sizeof flags);
        return raw;
    }

    // A Darwin sockaddr_in inside a struct necp_policy_condition_addr.
    std::vector<uint8_t> remoteAddressV4(const char* text) {
        uint8_t value[29] = {};
        value[0] = 32;
        value[1] = 16;
        value[2] = 2;
        inet_pton(AF_INET, text, value + 5);
        std::vector<uint8_t> raw;
        tlv(raw, 13, value, sizeof value);
        return raw;
    }

    void testDefaultPath() {
        FakeNetwork network;
        auto result = run(network, flagsParameter(0));
        std::vector<uint8_t> expected = { Result::flags, Result::clientID, Result::policyResult, Result::interfaceIndex,
            Result::effectiveMTU, Result::linkQuality, Result::gateway, Result::gateway, Result::interface };
        check(types(result) == expected, "default path: TLV order");
        if (types(result) != expected)
            return;
        check(result[0].u32() == (ResultFlags::satisfied | ResultFlags::hasIPv4 | ResultFlags::hasIPv6 | ResultFlags::isGlobalInternet),
            "default path: satisfied, IPv4, IPv6, global");
        check(result[1].value.size() == 16 && result[1].value[0] == 0x42, "default path: client ID");
        check(result[2].u32() == 0, "default path: no policy");
        check(result[3].u32() == 2, "default path: routed over eth0");
        check(result[4].u32() == 1500, "default path: MTU of eth0");
        check(result[5].value.size() == 1 && result[5].value[0] == 100, "default path: good link");
        check(result[6].value.size() == 28 && result[6].value[0] == 16 && result[6].value[1] == 2 &&
            std::memcmp(&result[6].value[4], v4("192.168.1.1").bytes, 4) == 0, "default path: IPv4 gateway");
        uint32_t scope;
        std::memcpy(&scope, &result[7].value[24], 4);
        check(result[7].value.size() == 28 && result[7].value[0] == 28 && result[7].value[1] == 30 &&
            std::memcmp(&result[7].value[8], v6("fe80::1").bytes, 16) == 0 && scope == 2, "default path: IPv6 gateway with scope");
        check(result[8].value.size() == 8 && result[8].u32() == 2, "default path: interface generation");
        uint32_t index;
        std::memcpy(&index, &result[8].value[4], 4);
        check(index == 2, "default path: interface index");
    }

    void testBoundLoopback() {
        FakeNetwork network;
        std::vector<uint8_t> raw;
        tlv(raw, 9, "lo", 3);
        auto result = run(network, raw);
        std::vector<uint8_t> expected = { Result::flags, Result::clientID, Result::policyResult, Result::policyResultParameter,
            Result::interfaceIndex, Result::interface };
        check(types(result) == expected, "bound to loopback: TLV order");
        if (types(result) != expected)
            return;
        check(result[0].u32() == (ResultFlags::satisfied | ResultFlags::isLocal | ResultFlags::isDirect), "bound to loopback: local, direct");
        check(result[2].u32() == 12 && result[3].u32() == 1, "bound to loopback: scoped to it");
        check(result[4].u32() == 1, "bound to loopback: routed over it");
    }

    void testBoundUnknown() {
        FakeNetwork network;
        std::vector<uint8_t> raw;
        tlv(raw, 9, "zz9", 4);
        auto bound = run(network, raw);
        auto plain = run(network, flagsParameter(0));
        check(types(bound) == types(plain) && bound[0].u32() == plain[0].u32(), "an unknown bound interface is ignored");
    }

    void testRequiredTypeMissing() {
        FakeNetwork network;
        std::vector<uint8_t> raw;
        uint8_t cellular = functionalCellular;
        tlv(raw, 111, &cellular, 1);
        auto result = run(network, raw);
        std::vector<uint8_t> expected = { Result::flags, Result::clientID, Result::policyResult };
        check(types(result) == expected && result[0].u32() == 0 && result[2].u32() == 0, "required cellular: unsatisfied, empty");
    }

    void testRequiredTypePresent() {
        FakeNetwork network;
        std::vector<uint8_t> raw;
        uint8_t wired = functionalWired;
        tlv(raw, 111, &wired, 1);
        auto result = run(network, raw);
        check(result.size() > 4 && (result[0].u32() & ResultFlags::satisfied) && result[2].u32() == 12 && result[4].u32() == 2,
            "required wired: scoped to eth0");
    }

    void testListener() {
        FakeNetwork network;
        auto result = run(network, flagsParameter(Flags::listener));
        check(!result.empty() && result[0].u32() == (ResultFlags::satisfied | ResultFlags::hasIPv4 | ResultFlags::hasIPv6),
            "listener: satisfied without local/direct/global flags");
    }

    void testRemoteLoopback() {
        FakeNetwork network;
        auto result = run(network, remoteAddressV4("127.0.0.1"));
        check(result.size() >= 4 && result[0].u32() == (ResultFlags::satisfied | ResultFlags::isLocal | ResultFlags::isDirect) &&
            result[2].u32() == 1 && result[3].type == Result::interfaceIndex && result[3].u32() == 1, "remote 127.0.0.1: passes over loopback");
    }

    void testRemoteOnLink() {
        FakeNetwork network;
        auto result = run(network, remoteAddressV4("192.168.1.20"));
        check(!result.empty() && result[0].u32() == (ResultFlags::satisfied | ResultFlags::isDirect | ResultFlags::hasIPv4 | ResultFlags::hasIPv6),
            "remote on-link address: direct");
        // The route has no gateway, so both default gateways are given.
        int gateways = 0;
        for (const auto& entry : result)
            gateways += entry.type == Result::gateway;
        check(gateways == 2, "remote on-link address: both gateways");
    }

    void testRemoteEndpointV6TrimsGateway() {
        FakeNetwork network;
        // A remote endpoint is not used for routing, but with the IPv4 default
        // route in use only the IPv4 gateway is given.
        uint8_t endpoint[28] = { 28, 30 };
        inet_pton(AF_INET6, "2001:db8::1", endpoint + 8);
        std::vector<uint8_t> raw;
        tlv(raw, 201, endpoint, sizeof endpoint);
        auto result = run(network, raw);
        int v4Gateways = 0, v6Gateways = 0;
        for (const auto& entry : result) {
            if (entry.type == Result::gateway)
                (entry.value[1] == 2 ? v4Gateways : v6Gateways)++;
        }
        check(v4Gateways == 1 && v6Gateways == 0, "remote IPv6 endpoint: IPv4 gateway only");
    }

    void testInterfaceDown() {
        FakeNetwork network;
        auto before = run(network, flagsParameter(0));
        network.setEthernet(false);
        auto after = run(network, flagsParameter(0));
        check(!after.empty() && after[0].u32() == 0, "interface down: unsatisfied, no IPv4/IPv6");
        for (const auto& entry : after)
            check(entry.type != Result::interfaceIndex && entry.type != Result::gateway, "interface down: no route TLVs");
        network.setEthernet(true);
        auto again = run(network, flagsParameter(0));
        check(types(again) == types(before) && again[0].u32() == before[0].u32(), "interface up again: satisfied");
        check(again.back().u32() != before.back().u32(), "interface up again: new generation");
    }

    void testMultipathOptions() {
        FakeNetwork network;
        auto result = run(network, flagsParameter(Flags::multipath));
        int options = 0;
        for (const auto& entry : result) {
            if (entry.type == Result::interfaceOption) {
                options++;
                check(entry.value.size() == 24 && entry.u32() == 2, "multipath: option for eth0");
            }
        }
        check(options == 1, "multipath: one interface option");
    }

    void testBackground() {
        FakeNetwork network;
        auto result = run(network, flagsParameter(0), openFlagBackground);
        bool found = false;
        for (const auto& entry : result)
            found |= entry.type == Result::effectiveTrafficClass && entry.u32() == 100;
        check(found, "background descriptor: background system traffic class");
    }

    void testInterfaceDetails() {
        FakeNetwork network;
        uint8_t details[interfaceDetailsSize];
        interfaceDetails(network, 2, details);
        uint32_t fields[6];
        std::memcpy(fields, details + 24, sizeof fields);
        check(std::strcmp(reinterpret_cast<char*>(details), "eth0") == 0, "details: name");
        check(fields[0] == 2 && fields[1] == 2 && fields[2] == functionalWired && fields[3] == 0, "details: index, generation, type");
        check(fields[4] == 0x3380, "details: netmask, broadcast, multicast, IPv4 and IPv6 routable");
        check(fields[5] == 1500, "details: MTU");
        uint32_t netmask, broadcast;
        std::memcpy(&netmask, details + 92, 4);
        std::memcpy(&broadcast, details + 96, 4);
        check(netmask == htonl(0xffffff00) && std::memcmp(&broadcast, v4("192.168.1.255").bytes, 4) == 0, "details: netmask and broadcast");

        interfaceDetails(network, 1, details);
        std::memcpy(fields, details + 24, sizeof fields);
        check(fields[2] == functionalLoopback && fields[4] == 0x80, "details: loopback type and flags");

        interfaceDetails(network, 99, details);
        bool zero = true;
        for (auto byte : details)
            zero &= byte == 0;
        check(zero, "details: unknown index is all zero");
    }

    void testMalformedParameters() {
        std::vector<uint8_t> raw = flagsParameter(0);
        raw.resize(raw.size() - 1);
        Parameters parameters;
        check(!parseParameters(raw.data(), raw.size(), parameters), "truncated TLV is rejected");
    }
}

int main() {
    testDefaultPath();
    testBoundLoopback();
    testBoundUnknown();
    testRequiredTypeMissing();
    testRequiredTypePresent();
    testListener();
    testRemoteLoopback();
    testRemoteOnLink();
    testRemoteEndpointV6TrimsGateway();
    testInterfaceDown();
    testMultipathOptions();
    testBackground();
    testInterfaceDetails();
    testMalformedParameters();
    if (failures) {
        std::printf("%d failure(s)\n", failures);
        return 1;
    }
    std::printf("PASS\n");
    return 0;
}
