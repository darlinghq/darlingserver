/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#pragma once

namespace DarlingServer {
    // procDirectory is an open /proc directory of the authenticated process.
    // A numeric PID supplied by a guest is not an authority.
    int checkTunnelNetworkAuthority(int tunnel, int procDirectory);
}
