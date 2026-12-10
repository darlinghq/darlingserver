/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#pragma once

#include <darlingserver/utility.hpp>
#include <cstdint>

namespace DarlingServer::KernelControl {
    int openSocket(FD& client);
    int querySocket(int client, uint32_t& unit);
    int attachUtun(int client, FD tunnel, uint32_t& unit);
}
