/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#pragma once

#include <darlingserver/utility.hpp>
#include <cstdint>

// NECP client and session descriptors (necp_open, necp_client_action,
// necp_session_open and necp_session_action of the xnu sources). A descriptor
// is one end of a socket pair whose other end darlingserver keeps; the guest's
// end is readable while one of its clients has a result it has not read.
// Status values are 0 or negative Linux errno values.
namespace DarlingServer {
    class Process;
}

namespace DarlingServer::Necp {
    int openClients(uint32_t flags, FD& descriptor);
    int clientAction(const Process& process, int descriptor, uint32_t action, uint64_t clientID,
        uint64_t clientIDLength, uint64_t buffer, uint64_t bufferSize, int64_t& result);

    int openSession(uint32_t flags, FD& descriptor);
    int sessionAction(const Process& process, int descriptor, uint32_t action, uint64_t input,
        uint64_t inputLength, uint64_t output, uint64_t outputLength);
}
