#!/bin/sh
# Usage: kqchan-send-inc.sh <source-root> <out.inc>
# Writes the real Kqchan::setup() and the send retry methods from src/kqchan.cpp.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source="$1/src/kqchan.cpp"
output=$2

sh "$here/extract-static.sh" "$source" DarlingServer::Kqchan::setup > "$output"
# absent in revisions before the retry timer
for name in _sendQueued _armSendRetry _stopMonitoring; do
	if grep -q "^void DarlingServer::Kqchan::$name(" "$source"; then
		sh "$here/extract-static.sh" "$source" "DarlingServer::Kqchan::$name" >> "$output"
	fi
done
