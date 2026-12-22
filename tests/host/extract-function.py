#!/usr/bin/env python3
# Usage: extract-function.py <call.cpp> <out.inc>
# Writes Call::callFromMessage and what it calls to reject a foreign guest (if the source has it) verbatim
# from the given call.cpp, so a test can compile the real bodies.
import sys

src, out = sys.argv[1], sys.argv[2]
lines = open(src).read().splitlines()

def function(start):
    depth, block, opened = 0, [], False
    for l in lines[start:]:
        block.append(l)
        depth += l.count("{") - l.count("}")
        opened = opened or "{" in l
        if opened and depth == 0:
            break
    return "\n".join(block) + "\n"

def starts(prefix):
    return [i for i, l in enumerate(lines) if l.startswith(prefix)]

found = starts("static void rejectForeignGuest(") + starts("std::shared_ptr<DarlingServer::Call> DarlingServer::Call::callFromMessage(")[:1]
open(out, "w").write("".join(function(i) for i in found))
