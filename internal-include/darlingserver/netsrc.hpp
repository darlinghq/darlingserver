/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#pragma once

// The source-address kernel control ("com.apple.netsrc"): a client writes a
// destination address and reads back the source address, interface and
// address-selection attributes the system would use for it.
namespace DarlingServer::NetSource {
    // Answers the requests queued on the server end `fd` of a connected
    // control socket. Returns false once the client has closed its end.
    bool serve(int fd);
}
