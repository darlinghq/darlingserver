/* Copyright (C) 2026 Lubos Dolezel. */
#ifndef DARLINGSERVER_LAUNCH_REQUIREMENT_H
#define DARLINGSERVER_LAUNCH_REQUIREMENT_H

/*
 * Internal spawn policy encoding. Two bytes, version and group, precede
 * the facts. Each fact comprises its kind, a big-endian uint16 byte count,
 * and its payload. The payload is a sequence of values, each preceded by
 * a big-endian uint16 byte count. Identifiers are UTF-8 bytes, a category
 * is one byte, and a CDHash is the binary hash recorded by code signing.
 * A fact tests membership in its list of values.
 */
#define DSERVER_LAUNCH_REQUIREMENT_POLICY "org.darlinghq.launch-requirement"
#define DSERVER_LAUNCH_REQUIREMENT_VERSION 1
#define DSERVER_LAUNCH_REQUIREMENT_MAX 4096
#define DSERVER_LAUNCH_REQUIREMENT_ALL 1
#define DSERVER_LAUNCH_REQUIREMENT_ANY 2
#define DSERVER_LAUNCH_FACT_IDENTIFIER 1
#define DSERVER_LAUNCH_FACT_TEAM 2
#define DSERVER_LAUNCH_FACT_CATEGORY 3
#define DSERVER_LAUNCH_FACT_CDHASH 4

#endif
