#!/bin/sh
# Usage: vchroot-inc.sh <source-root> <output-directory>
set -eu
root=$1
out=$2
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$out"
sh "$here/extract-static.sh" "$root/src/process.cpp" \
	DarlingServer::Process::vchrootPath DarlingServer::Process::setVchrootDirectory > "$out/process.inc"
sh "$here/extract-static.sh" "$root/src/call.cpp" \
	DarlingServer::Call::Vchroot::processCall DarlingServer::Call::VchrootPath::processCall > "$out/call.inc"
python3 -B "$root/scripts/generate-rpc-wrappers.py" "$out/include/darlingserver/rpc.h" \
	"$out/rpc-internal.h" "$out/rpc.c" darlingserver/rpc.h
# Keep the generated descriptor-owning destructor in the host Call shell.
python3 -B - "$out/rpc-internal.h" "$out/destructor.inc" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1]).read_text().replace('\\\n', '\n')
start = source.index('~Vchroot() {')
opening = source.index('{', start)
depth = 0
for end in range(opening, len(source)):
    depth += (source[end] == '{') - (source[end] == '}')
    if depth == 0:
        Path(sys.argv[2]).write_text(source[start:end + 1] + '\n')
        break
else:
    raise ValueError('Generated Vchroot destructor is incomplete')
PY
