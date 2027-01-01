/* Copyright (C) 2026 Darling contributors */
#ifndef DARLINGSERVER_SPAWN_RESPONSIBILITY_H
#define DARLINGSERVER_SPAWN_RESPONSIBILITY_H

/*
 * Internal spawn policy: with a length other than zero, the new image is its own responsible process,
 * whatever process was responsible for the one that spawned it. The data pointer is not used.
 */
#define DSERVER_SPAWN_DISCLAIM_POLICY "org.darlinghq.disclaim"

#endif
