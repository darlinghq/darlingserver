/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#include <darlingserver/necp.hpp>
#include <darlingserver/necp-evaluator.hpp>
#include <darlingserver/monitor.hpp>
#include <darlingserver/process.hpp>
#include <darlingserver/route-lookup.hpp>
#include <darlingserver/server.hpp>

#include <cerrno>
#include <cstring>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <map>
#include <memory>
#include <mutex>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <vector>

using DarlingServer::FD;
using DarlingServer::Monitor;
using DarlingServer::Process;
using DarlingServer::Server;
using namespace DarlingServer::Necp;
namespace RouteLookup = DarlingServer::RouteLookup;

// Actions and their errors follow necp_client_action and necp_session_action
// in the xnu sources (bsd/net/necp_client.c, bsd/net/necp.c), checked against
// macOS 26.7 for the client actions (darling/tests/necp-client.c in
// darling-xnu). Differences from the kernel:
// - Opening observer descriptors and NECP sessions needs no entitlement or
//   privilege.
// - Session policies are kept and can be read back, but are not applied.
// - There are no network agents and no nexus flows: the agent actions find no
//   agent, ADD_FLOW is refused, and signing resolver answers is not offered.
// - A client descriptor survives fork(), and the guest end can be read (it
//   then gives the readiness byte).
// - Results are recomputed when Linux reports a link, address or route
//   change.

namespace {
    namespace Action {
        constexpr uint32_t add = 1;
        constexpr uint32_t remove = 2;
        constexpr uint32_t copyParameters = 3;
        constexpr uint32_t copyResult = 4;
        constexpr uint32_t copyList = 5;
        constexpr uint32_t requestNexusInstance = 6;
        constexpr uint32_t agent = 7;
        constexpr uint32_t copyAgent = 8;
        constexpr uint32_t copyInterface = 9;
        constexpr uint32_t setStatistics = 10;
        constexpr uint32_t copyRouteStatistics = 11;
        constexpr uint32_t agentUse = 12;
        constexpr uint32_t mapSysctls = 13;
        constexpr uint32_t updateCache = 14;
        constexpr uint32_t copyClientUpdate = 15;
        constexpr uint32_t copyUpdatedResult = 16;
        constexpr uint32_t addFlow = 17;
        constexpr uint32_t removeFlow = 18;
        constexpr uint32_t claim = 19;
        constexpr uint32_t sign = 20;
        constexpr uint32_t getInterfaceAddress = 21;
        constexpr uint32_t acquireAgentToken = 22;
        constexpr uint32_t validate = 23;
        constexpr uint32_t getSignedClientID = 24;
        constexpr uint32_t setSignedClientID = 25;
        constexpr uint32_t copyUpdatedResultFinal = 26;
        constexpr uint32_t getFlowStatistics = 27;
    }

    namespace SessionAction {
        constexpr uint32_t policyAdd = 1;
        constexpr uint32_t policyGet = 2;
        constexpr uint32_t policyDelete = 3;
        constexpr uint32_t policyApplyAll = 4;
        constexpr uint32_t policyListAll = 5;
        constexpr uint32_t policyDeleteAll = 6;
        constexpr uint32_t setSessionPriority = 7;
        constexpr uint32_t lockSessionToProc = 8;
        constexpr uint32_t registerService = 9;
        constexpr uint32_t unregisterService = 10;
        constexpr uint32_t policyDumpAll = 11;
        constexpr uint32_t addDomainFilter = 12;
        constexpr uint32_t removeDomainFilter = 13;
        constexpr uint32_t removeAllDomainFilters = 14;
        constexpr uint32_t addDomainTrie = 15;
        constexpr uint32_t removeDomainTrie = 16;
        constexpr uint32_t removeAllDomainTries = 17;
        constexpr uint32_t trieDumpAll = 18;
    }

    constexpr uint32_t openFlagObserver = 0x1;
    constexpr uint32_t openFlagPushObserver = 0x4;
    constexpr size_t maxParameters = 2048;    // NECP_MAX_CLIENT_PARAMETERS_SIZE
    constexpr size_t routeStatisticsSize = 72; // struct necp_stat_counts
    constexpr size_t oldestInterfaceDetails = 48; // up to and including mtu
    constexpr uint8_t tlvPolicyID = 5;         // NECP_TLV_POLICY_ID
    constexpr size_t maxPolicy = 64 * 1024;

    struct Client {
        ClientID id;
        std::vector<uint8_t> parameters;
        std::vector<uint8_t> result;
        bool read = false;
    };

    struct Descriptor {
        uint64_t cookie = 0;
        uint32_t flags = 0;
        bool session = false;
        std::shared_ptr<Monitor> monitor;
        std::vector<Client> clients;
        bool signalled = false;
        std::map<uint32_t, std::vector<uint8_t>> policies;
        uint32_t nextID = 1;
    };

    std::mutex lock;
    std::map<uint64_t, std::shared_ptr<Descriptor>> registry;
    std::shared_ptr<Monitor> changeMonitor;

    struct InterfaceState {
        bool up = false;
        uint32_t generation = 0;
    };
    std::map<std::string, InterfaceState> interfaceStates;
    uint32_t lastGeneration = 0;

    int socketCookie(int fd, uint64_t& cookie) {
        socklen_t length = sizeof cookie;
        if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &length) < 0)
            return -errno;
        return length == sizeof cookie ? 0 : -EINVAL;
    }

    // The network as Linux sees it, read once per evaluation round.
    class LinuxNetwork : public NetworkView {
        std::vector<InterfaceInfo> _interfaces;
        struct Key {
            uint8_t family;
            uint8_t bytes[16];
            unsigned scope;
            bool operator<(const Key& other) const {
                if (family != other.family) return family < other.family;
                if (scope != other.scope) return scope < other.scope;
                return std::memcmp(bytes, other.bytes, sizeof bytes) < 0;
            }
        };
        mutable std::map<Key, std::pair<bool, RouteInfo>> _routes;

        static unsigned prefixLength(const struct sockaddr* mask) {
            if (!mask)
                return 0;
            const uint8_t* bytes;
            size_t size;
            if (mask->sa_family == AF_INET) {
                bytes = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const struct sockaddr_in*>(mask)->sin_addr);
                size = 4;
            } else if (mask->sa_family == AF_INET6) {
                bytes = reinterpret_cast<const struct sockaddr_in6*>(mask)->sin6_addr.s6_addr;
                size = 16;
            } else {
                return 0;
            }
            unsigned length = 0;
            for (size_t index = 0; index < size; ++index)
                length += __builtin_popcount(bytes[index]);
            return length;
        }

        static bool copyAddress(const struct sockaddr* source, Address& address) {
            if (!source)
                return false;
            address = Address{};
            if (source->sa_family == AF_INET) {
                address.family = AF_INET;
                std::memcpy(address.bytes, &reinterpret_cast<const struct sockaddr_in*>(source)->sin_addr, 4);
                return true;
            }
            if (source->sa_family == AF_INET6) {
                address.family = AF_INET6;
                std::memcpy(address.bytes, &reinterpret_cast<const struct sockaddr_in6*>(source)->sin6_addr, 16);
                return true;
            }
            return false;
        }

        static uint32_t functionalType(const std::string& name, unsigned short hardwareType, bool loopback) {
            if (loopback || hardwareType == ARPHRD_LOOPBACK)
                return functionalLoopback;
            if (hardwareType != ARPHRD_ETHER)
                return functionalUnknown;
            struct stat info;
            std::string base = "/sys/class/net/" + name;
            if (stat((base + "/wireless").c_str(), &info) == 0 || stat((base + "/phy80211").c_str(), &info) == 0)
                return functionalWifiInfra;
            return functionalWired;
        }

    public:
        LinuxNetwork() {
            struct ifaddrs* list = nullptr;
            if (getifaddrs(&list) < 0)
                return;
            std::map<unsigned, InterfaceInfo> byIndex;
            for (auto entry = list; entry; entry = entry->ifa_next) {
                unsigned index = if_nametoindex(entry->ifa_name);
                if (!index)
                    continue;
                // Labelled IPv4 aliases ("eth0:1") belong to their interface.
                auto& interface = byIndex[index];
                if (interface.index == 0) {
                    interface.index = index;
                    char name[IF_NAMESIZE] = {};
                    interface.name = if_indextoname(index, name) ? name : entry->ifa_name;
                }
                interface.up = (entry->ifa_flags & IFF_UP) && (entry->ifa_flags & IFF_RUNNING);
                interface.loopback = entry->ifa_flags & IFF_LOOPBACK;
                interface.pointToPoint = entry->ifa_flags & IFF_POINTOPOINT;
                interface.broadcast = entry->ifa_flags & IFF_BROADCAST;
                interface.multicast = entry->ifa_flags & IFF_MULTICAST;
                InterfaceAddress address;
                if (copyAddress(entry->ifa_addr, address.address)) {
                    address.prefix = prefixLength(entry->ifa_netmask);
                    if ((entry->ifa_flags & IFF_BROADCAST) && entry->ifa_broadaddr && entry->ifa_addr->sa_family == AF_INET)
                        copyAddress(entry->ifa_broadaddr, address.broadcast);
                    interface.addresses.push_back(address);
                }
            }
            freeifaddrs(list);

            for (auto& [index, interface] : byIndex) {
                RouteLookup::Interface details;
                if (RouteLookup::describeInterface(index, details)) {
                    interface.mtu = details.mtu;
                    interface.functionalType = functionalType(interface.name, details.hardwareType, interface.loopback);
                } else {
                    interface.functionalType = interface.loopback ? functionalLoopback : functionalUnknown;
                }
                auto& state = interfaceStates[interface.name];
                if (!state.generation || state.up != interface.up) {
                    state.generation = ++lastGeneration;
                    state.up = interface.up;
                }
                interface.generation = state.generation;
                _interfaces.push_back(std::move(interface));
            }
        }

        const std::vector<InterfaceInfo>& interfaces() const override {
            return _interfaces;
        }

        bool route(const Address& destination, unsigned scope, RouteInfo& route) const override {
            Key key = {};
            key.family = destination.family;
            std::memcpy(key.bytes, destination.bytes, sizeof key.bytes);
            key.scope = scope;
            auto cached = _routes.find(key);
            if (cached != _routes.end()) {
                route = cached->second.second;
                return cached->second.first;
            }
            RouteLookup::Route found;
            bool ok = RouteLookup::lookup(destination, scope, false, found) == 0 &&
                (found.type == RTN_UNICAST || found.type == RTN_LOCAL) && found.interface != 0;
            if (ok) {
                route = RouteInfo{};
                route.interface = found.interface;
                route.gateway = found.gateway;
                route.mtu = found.mtu;
                route.local = found.type == RTN_LOCAL;
                // A route through an interface that is down cannot be used.
                auto interface = this->interface(found.interface);
                if (interface && !interface->up && !interface->loopback)
                    ok = false;
            }
            _routes[key] = { ok, route };
            return ok;
        }
    };

    std::shared_ptr<Descriptor> lookup(int fd) {
        uint64_t cookie;
        if (socketCookie(fd, cookie) < 0)
            return {};
        auto entry = registry.find(cookie);
        return entry == registry.end() ? nullptr : entry->second;
    }

    // Makes the guest end readable exactly while a client has an unread
    // result. `guest` is the guest's end if the caller has it; without it
    // the readiness byte can only be added.
    void updateReadiness(Descriptor& descriptor, int guest) {
        bool unread = false;
        for (const auto& client : descriptor.clients) {
            if (!client.read) {
                unread = true;
                break;
            }
        }
        if (unread && !descriptor.signalled && descriptor.monitor) {
            static const uint8_t byte = 1;
            if (send(descriptor.monitor->fd()->fd(), &byte, 1, MSG_DONTWAIT | MSG_NOSIGNAL) == 1)
                descriptor.signalled = true;
        } else if (!unread && descriptor.signalled && guest >= 0) {
            uint8_t byte;
            while (recv(guest, &byte, 1, MSG_DONTWAIT) == 1)
                continue;
            descriptor.signalled = false;
        }
    }

    void evaluateClient(Client& client, uint32_t openFlags, const NetworkView& network) {
        Parameters parameters;
        parseParameters(client.parameters.data(), client.parameters.size(), parameters);
        auto result = evaluate(client.id, parameters, network, openFlags);
        if (result != client.result) {
            client.result = std::move(result);
            client.read = false;
        }
    }

    void networkChanged() {
        std::lock_guard guard(lock);
        if (registry.empty())
            return;
        LinuxNetwork network;
        for (auto& [cookie, descriptor] : registry) {
            for (auto& client : descriptor->clients)
                evaluateClient(client, descriptor->flags, network);
            updateReadiness(*descriptor, -1);
        }
    }

    void drainChanges(const std::shared_ptr<Monitor>& monitor) {
        alignas(struct nlmsghdr) char buffer[16384];
        while (recv(monitor->fd()->fd(), buffer, sizeof buffer, MSG_DONTWAIT) > 0)
            continue;
        networkChanged();
    }

    // Called with `lock` held.
    void watchNetwork() {
        if (changeMonitor)
            return;
        FD netlink(socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE));
        if (netlink.fd() < 0)
            return;
        struct sockaddr_nl local = {};
        local.nl_family = AF_NETLINK;
        local.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
        if (bind(netlink.fd(), reinterpret_cast<struct sockaddr*>(&local), sizeof local) < 0)
            return;
        auto monitor = std::make_shared<Monitor>(std::make_shared<FD>(std::move(netlink)), Monitor::Event::Readable,
            false, false, [](std::shared_ptr<Monitor> monitor, Monitor::Event) { drainChanges(monitor); });
        try {
            Server::sharedInstance().addMonitor(monitor);
        } catch (const std::system_error&) {
            return;
        }
        changeMonitor = monitor;
    }

    void descriptorClosed(uint64_t cookie) {
        std::shared_ptr<Descriptor> descriptor;
        {
            std::lock_guard guard(lock);
            auto entry = registry.find(cookie);
            if (entry == registry.end())
                return;
            descriptor = entry->second;
            registry.erase(entry);
        }
        if (descriptor->monitor)
            Server::sharedInstance().removeMonitor(descriptor->monitor);
    }

    int openDescriptor(uint32_t flags, bool session, FD& client) {
        int pair[2];
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) < 0)
            return -errno;
        FD serverEnd(pair[0]);
        FD guestEnd(pair[1]);
        // Nothing but the readiness byte travels over the pair.
        shutdown(guestEnd.fd(), SHUT_WR);

        auto descriptor = std::make_shared<Descriptor>();
        int status = socketCookie(guestEnd.fd(), descriptor->cookie);
        if (status < 0)
            return status;
        descriptor->flags = flags;
        descriptor->session = session;
        uint64_t cookie = descriptor->cookie;
        descriptor->monitor = std::make_shared<Monitor>(std::make_shared<FD>(std::move(serverEnd)), Monitor::Event::HangUp,
            false, false, [cookie](std::shared_ptr<Monitor>, Monitor::Event events) {
                if (!!(events & (Monitor::Event::HangUp | Monitor::Event::Error)))
                    descriptorClosed(cookie);
            });
        {
            std::lock_guard guard(lock);
            if (!registry.emplace(cookie, descriptor).second)
                return -EEXIST;
            if (!session)
                watchNetwork();
        }
        try {
            Server::sharedInstance().addMonitor(descriptor->monitor);
        } catch (const std::system_error& error) {
            std::lock_guard guard(lock);
            registry.erase(cookie);
            return -error.code().value();
        }
        client = std::move(guestEnd);
        return 0;
    }

    int readGuest(const Process& process, uint64_t address, void* buffer, size_t length) {
        int code = 0;
        if (!process.readMemory(address, buffer, length, &code))
            return code ? -code : -EFAULT;
        return 0;
    }

    int writeGuest(const Process& process, uint64_t address, const void* buffer, size_t length) {
        int code = 0;
        if (!process.writeMemory(address, buffer, length, &code))
            return code ? -code : -EFAULT;
        return 0;
    }

    bool isNull(const ClientID& id) {
        for (auto byte : id) {
            if (byte)
                return false;
        }
        return true;
    }

    Client* findClient(Descriptor& descriptor, const ClientID& id) {
        for (auto& client : descriptor.clients) {
            if (client.id == id)
                return &client;
        }
        return nullptr;
    }

    // Reads the client ID argument of an action that needs one.
    int readClientID(const Process& process, uint64_t address, uint64_t length, ClientID& id, int wrongLength) {
        if (!address || length != id.size())
            return wrongLength;
        return readGuest(process, address, id.data(), id.size());
    }

    int copy(const Process& process, Descriptor& descriptor, int guest, uint32_t action, uint64_t clientID,
            uint64_t clientIDLength, uint64_t buffer, uint64_t bufferSize, int64_t& result) {
        if (!buffer || !bufferSize)
            return -EINVAL;
        ClientID id = {};
        if (clientID) {
            if (clientIDLength != id.size())
                return -ERANGE;
            int status = readGuest(process, clientID, id.data(), id.size());
            if (status < 0)
                return status;
        }
        bool observed = false;
        Client* client = nullptr;
        if (isNull(id)) {
            if (action != Action::copyParameters) {
                for (auto& candidate : descriptor.clients) {
                    if (!candidate.read) {
                        client = &candidate;
                        break;
                    }
                }
            }
        } else {
            client = findClient(descriptor, id);
            if (!client && (descriptor.flags & openFlagObserver)) {
                // Observers may look at the clients of other descriptors.
                for (auto& [cookie, other] : registry) {
                    if ((client = findClient(*other, id))) {
                        observed = true;
                        break;
                    }
                }
            }
        }
        if (!client)
            return -ENOENT;

        if (action == Action::copyParameters) {
            if (bufferSize < client->parameters.size())
                return -EINVAL;
            int status = writeGuest(process, buffer, client->parameters.data(), client->parameters.size());
            if (status < 0)
                return status;
            result = client->parameters.size();
            return 0;
        }
        if ((action == Action::copyUpdatedResult || action == Action::copyUpdatedResultFinal) && client->read) {
            result = 0;
            return 0;
        }
        if (bufferSize < client->result.size()) {
            if (action == Action::copyUpdatedResultFinal && !observed) {
                client->read = true;
                updateReadiness(descriptor, guest);
            }
            return -EINVAL;
        }
        int status = writeGuest(process, buffer, client->result.data(), client->result.size());
        if (status < 0)
            return status;
        result = client->result.size();
        if (!observed) {
            client->read = true;
            updateReadiness(descriptor, guest);
        }
        return 0;
    }
}

int DarlingServer::Necp::openClients(uint32_t flags, FD& descriptor) {
    return openDescriptor(flags, false, descriptor);
}

int DarlingServer::Necp::openSession(uint32_t flags, FD& descriptor) {
    (void) flags;
    return openDescriptor(0, true, descriptor);
}

int DarlingServer::Necp::clientAction(const Process& process, int fd, uint32_t action, uint64_t clientID,
        uint64_t clientIDLength, uint64_t buffer, uint64_t bufferSize, int64_t& result) {
    result = 0;
    std::lock_guard guard(lock);
    auto descriptor = lookup(fd);
    if (!descriptor || descriptor->session)
        return -ENODEV;

    switch (action) {
        case Action::add: {
            if (descriptor->flags & openFlagPushObserver)
                return -EINVAL;
            if (!clientID || clientIDLength != sizeof(ClientID) || !buffer || !bufferSize || bufferSize > maxParameters)
                return -EINVAL;
            Client client;
            client.parameters.resize(bufferSize);
            int status = readGuest(process, buffer, client.parameters.data(), bufferSize);
            if (status < 0)
                return status;
            if (getrandom(client.id.data(), client.id.size(), 0) != (ssize_t)client.id.size())
                return -EAGAIN;
            client.id[9] &= ~1; // client IDs, unlike flow IDs, have this bit clear
            status = writeGuest(process, clientID, client.id.data(), client.id.size());
            if (status < 0)
                return status;
            LinuxNetwork network;
            evaluateClient(client, descriptor->flags, network);
            client.read = false;
            descriptor->clients.push_back(std::move(client));
            updateReadiness(*descriptor, fd);
            return 0;
        }

        case Action::remove: {
            ClientID id;
            int status = readClientID(process, clientID, clientIDLength, id, -EINVAL);
            if (status < 0)
                return status;
            for (auto entry = descriptor->clients.begin(); entry != descriptor->clients.end(); ++entry) {
                if (entry->id == id) {
                    descriptor->clients.erase(entry);
                    updateReadiness(*descriptor, fd);
                    return 0;
                }
            }
            return -ENOENT;
        }

        case Action::copyParameters:
        case Action::copyResult:
        case Action::copyUpdatedResult:
        case Action::copyUpdatedResultFinal:
            return copy(process, *descriptor, fd, action, clientID, clientIDLength, buffer, bufferSize, result);

        case Action::copyList: {
            if (!buffer || bufferSize < sizeof(uint32_t))
                return -EINVAL;
            if (!(descriptor->flags & openFlagObserver))
                return -EACCES;
            uint32_t requested;
            int status = readGuest(process, buffer, &requested, sizeof requested);
            if (status < 0)
                return status;
            if (bufferSize - sizeof(uint32_t) != uint64_t(requested) * sizeof(ClientID))
                return -EINVAL;
            std::vector<ClientID> all;
            for (auto& [cookie, other] : registry) {
                for (auto& client : other->clients)
                    all.push_back(client.id);
            }
            uint32_t count = all.size();
            status = writeGuest(process, buffer, &count, sizeof count);
            if (status < 0)
                return status;
            size_t copied = std::min<size_t>(requested, all.size());
            if (copied) {
                status = writeGuest(process, buffer + sizeof(uint32_t), all.data(), copied * sizeof(ClientID));
                if (status < 0)
                    return status;
            }
            return 0;
        }

        case Action::agent: {
            ClientID id;
            int status = readClientID(process, clientID, clientIDLength, id, -EINVAL);
            if (status < 0)
                return status;
            if (!buffer || !bufferSize)
                return -EINVAL;
            // No network agent exists to trigger or assert.
            return -ENOENT;
        }

        case Action::copyAgent: {
            ClientID id;
            int status = readClientID(process, clientID, clientIDLength, id, -EINVAL);
            if (status < 0)
                return status;
            return -ENOENT;
        }

        case Action::agentUse:
        case Action::acquireAgentToken:
        case Action::claim:
        case Action::removeFlow:
        case Action::getFlowStatistics:
            return -ENOENT;

        case Action::copyInterface: {
            uint32_t index;
            if (!clientID || clientIDLength != sizeof index || !buffer || bufferSize < oldestInterfaceDetails)
                return -EINVAL;
            int status = readGuest(process, clientID, &index, sizeof index);
            if (status < 0)
                return status;
            if (!index)
                return -ENOENT;
            uint8_t details[interfaceDetailsSize];
            LinuxNetwork network;
            interfaceDetails(network, index, details);
            return writeGuest(process, buffer, details, std::min<uint64_t>(bufferSize, sizeof details));
        }

        case Action::copyRouteStatistics: {
            ClientID id;
            int status = readClientID(process, clientID, clientIDLength, id, -EINVAL);
            if (status < 0)
                return status;
            if (!buffer || bufferSize < routeStatisticsSize)
                return -EINVAL;
            if (!findClient(*descriptor, id))
                return -ENOENT;
            // No per-route counters are kept.
            uint8_t zero[routeStatisticsSize] = {};
            return writeGuest(process, buffer, zero, sizeof zero);
        }

        case Action::updateCache:
            if (!buffer || !bufferSize)
                return -EINVAL;
            // The kernel keeps connection heuristics per route; nothing uses them here.
            return 0;

        case Action::copyClientUpdate:
            if (!(descriptor->flags & openFlagPushObserver))
                return -EINVAL;
            return -ENOENT;

        case Action::addFlow:
            return -EINVAL;

        case Action::requestNexusInstance:
        case Action::setStatistics:
        case Action::mapSysctls:
        case Action::sign:
        case Action::validate:
        case Action::getSignedClientID:
        case Action::setSignedClientID:
        case Action::getInterfaceAddress:
            return -EOPNOTSUPP;

        default:
            return -EINVAL;
    }
}

int DarlingServer::Necp::sessionAction(const Process& process, int fd, uint32_t action, uint64_t input,
        uint64_t inputLength, uint64_t output, uint64_t outputLength) {
    std::lock_guard guard(lock);
    auto descriptor = lookup(fd);
    if (!descriptor || !descriptor->session)
        return -EINVAL;

    auto newID = [&](uint64_t out, uint64_t outLength) -> int {
        if (!out || outLength < sizeof(uint32_t))
            return -EINVAL;
        uint32_t id = descriptor->nextID++;
        return writeGuest(process, out, &id, sizeof id);
    };
    auto readID = [&](uint32_t& id) -> int {
        if (!input || inputLength < sizeof id)
            return -EINVAL;
        return readGuest(process, input, &id, sizeof id);
    };

    switch (action) {
        case SessionAction::policyAdd: {
            if (!input || !inputLength || inputLength > maxPolicy)
                return -EINVAL;
            std::vector<uint8_t> policy(inputLength);
            int status = readGuest(process, input, policy.data(), policy.size());
            if (status < 0)
                return status;
            if (!output || outputLength < sizeof(uint32_t))
                return -EINVAL;
            uint32_t id = descriptor->nextID;
            status = writeGuest(process, output, &id, sizeof id);
            if (status < 0)
                return status;
            descriptor->nextID++;
            descriptor->policies[id] = std::move(policy);
            return 0;
        }
        case SessionAction::policyGet: {
            uint32_t id;
            int status = readID(id);
            if (status < 0)
                return status;
            auto entry = descriptor->policies.find(id);
            if (entry == descriptor->policies.end())
                return -ENOENT;
            if (!output || outputLength < entry->second.size())
                return -EINVAL;
            return writeGuest(process, output, entry->second.data(), entry->second.size());
        }
        case SessionAction::policyDelete: {
            uint32_t id;
            int status = readID(id);
            if (status < 0)
                return status;
            return descriptor->policies.erase(id) ? 0 : -ENOENT;
        }
        case SessionAction::policyListAll: {
            std::vector<uint8_t> list;
            for (auto& [id, policy] : descriptor->policies) {
                uint8_t tlv[9];
                uint32_t length = sizeof id;
                tlv[0] = tlvPolicyID;
                std::memcpy(tlv + 1, &length, 4);
                std::memcpy(tlv + 5, &id, 4);
                list.insert(list.end(), tlv, tlv + sizeof tlv);
            }
            if (list.empty())
                return 0;
            if (!output || outputLength < list.size())
                return -EINVAL;
            return writeGuest(process, output, list.data(), list.size());
        }
        case SessionAction::policyDeleteAll:
            descriptor->policies.clear();
            return 0;
        case SessionAction::policyDumpAll: {
            if (!output || !outputLength)
                return -EINVAL;
            // No kernel policies are in force: an empty dump.
            uint32_t length = 0;
            return writeGuest(process, output, &length, std::min<uint64_t>(outputLength, sizeof length));
        }
        case SessionAction::addDomainFilter:
        case SessionAction::addDomainTrie:
            if (!input || !inputLength)
                return -EINVAL;
            return newID(output, outputLength);
        case SessionAction::trieDumpAll: {
            if (!output || !outputLength)
                return -EINVAL;
            uint8_t count = 0;
            return writeGuest(process, output, &count, sizeof count);
        }
        case SessionAction::policyApplyAll:
        case SessionAction::setSessionPriority:
        case SessionAction::lockSessionToProc:
        case SessionAction::registerService:
        case SessionAction::unregisterService:
        case SessionAction::removeDomainFilter:
        case SessionAction::removeAllDomainFilters:
        case SessionAction::removeDomainTrie:
        case SessionAction::removeAllDomainTries:
            return 0;
        default:
            return -EINVAL;
    }
}
