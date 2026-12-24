/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#pragma once

#include <darlingserver/utility.hpp>
#include <array>
#include <cstdint>

namespace DarlingServer::KernelControl {
    int openSocket(FD& client);
    int querySocket(int client, uint32_t& unit);
    int attachUtun(int client, FD tunnel, uint32_t& unit);
    int attachNetSource(int client);

    using ChannelID = std::array<uint8_t, 16>;

    int enableChannel(int client, int callerProcDirectory, uint64_t callerIdentity);
    int disableChannel(int client);
    int getChannelID(int client, ChannelID& id);
    int openChannel(const ChannelID& id, uint64_t callerIdentity, FD& client);
}
