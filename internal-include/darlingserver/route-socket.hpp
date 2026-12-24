/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 Lubos Dolezel */
#pragma once

#include <darlingserver/utility.hpp>
#include <sys/types.h>

// PF_ROUTE sockets (route(4)). The guest gets one end of a socket pair; the
// server reads the routing messages written to it and answers them.
namespace DarlingServer::RouteSocket {
    // sender is the guest process ID put into rtm_pid of the replies.
    int openSocket(FD& client, pid_t sender);
}
