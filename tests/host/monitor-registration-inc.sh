#!/bin/sh
# Usage: monitor-registration-inc.sh <source-root> <out.inc>
# Writes the real monitor registry and Monitor methods from src/server.cpp.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source="$1/src/server.cpp"
output=$2

# The helper is absent in revisions before the exception-safety fix.
if grep -q '^static void reserveMonitorSlot(' "$source"; then
	sh "$here/extract-static.sh" "$source" reserveMonitorSlot > "$output"
else
	: > "$output"
fi
sh "$here/extract-static.sh" "$source" \
	DarlingServer::Server::addMonitor DarlingServer::Server::removeMonitor >> "$output"

# The constructor has a multiline initializer and an empty body. Suppress its
# existing initializer-order/enum warnings only while compiling that constructor.
printf '%s\n' '#pragma GCC diagnostic push' \
	'#pragma GCC diagnostic ignored "-Wreorder"' \
	'#pragma GCC diagnostic ignored "-Wextra"' >> "$output"
awk '
	/^DarlingServer::Monitor::Monitor\(/ { active = 1 }
	active { print }
	active && /^[ \t]*[{][}];$/ { complete = 1; exit }
	END { exit complete ? 0 : 1 }
' "$source" >> "$output"
printf '%s\n' '#pragma GCC diagnostic pop' >> "$output"
sh "$here/extract-static.sh" "$source" DarlingServer::Monitor::fd >> "$output"
