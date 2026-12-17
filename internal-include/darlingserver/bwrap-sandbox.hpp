/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling Developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _DARLINGSERVER_BWRAP_SANDBOX_HPP_
#define _DARLINGSERVER_BWRAP_SANDBOX_HPP_

#include <string>
#include <vector>

namespace DarlingServer::BwrapSandbox {
	// The optional bubblewrap mode.
	//
	// When DARLING_BWRAP is set and this server runs in the rootless mode, it re-executes itself under
	// bubblewrap: that program makes the user namespace, the mount namespace and the overlay over the
	// prefix before anything else here runs, and the server that continues inside skips the mounts
	// bubblewrap made (see main()). What it is for is a host whose own namespace or mount setup this
	// server cannot use - a Flatpak sandbox, for instance, where bubblewrap is the tool that knows how
	// to make them.
	//
	// bubblewrap is not a dependency of this server. No header, library or build option of it is used,
	// the sandbox is one exec of a program found on the host, and nothing changes when it is absent:
	// the setting is then ignored, with one line on standard error, and the container starts the way
	// it always does. It is looked for on a fixed list of directories - never on the user's PATH - and
	// only a program this user could not have put there is used: a regular file that group and others
	// cannot write, in a directory only its owner can write, and whose owner is not the id this
	// process runs as. (In the rootless mode this process is the user - uid 0 of the namespace the
	// launcher made - while root's own files appear as an id that is not mapped there, so that last
	// rule is what keeps the user's own program from being run.)

	// The marker this server sets for the child it starts inside the sandbox, so that the child knows
	// not to enter it again and to leave the overlay to bubblewrap. It is set by this server; what a
	// user's own environment says is checked against the process's own facts (see RunMode::detect()).
	extern const char* const MarkerName;

	// Whether the environment asks for the sandbox: DARLING_BWRAP is set to a true value (one starting
	// with '1', 't' or 'T'), and the rootless mode is in effect. The launcher removes DARLING_ROOTLESS
	// from this server's environment - the run mode is then what says the setting was in effect - so
	// `rootlessInEffect` carries that fact rather than a second environment variable.
	bool requested(const char* bwrapSetting, bool rootlessInEffect);

	// Whether this process carries the marker, i.e. it is the child of a sandbox this server entered.
	bool markerSet();

	// The bubblewrap to use: the first `bwrap` on `path` (a colon-separated list of directories) that
	// is a regular file this user could not have put there - executable, writable by neither group nor
	// others, in a directory writable by its owner only, and not owned by the id this process runs as
	// (see the note above). An empty string when there is none, which means the settings are ignored.
	// An empty component names the working directory and is skipped, so a PATH of ":" does not mean
	// anything here.
	std::string findBubblewrap(const char* path);

	// The command line for the sandbox: bubblewrap's own options, then `--`, then the command to run -
	// this server with its arguments unchanged. `workdir` is the overlay's work directory (the same
	// one the kernel's overlayfs uses), `image` the read-only system image the prefix is assembled on.
	// The paths are passed as single arguments, so a prefix with spaces, commas or colons in it needs
	// no escaping - unlike the kernel mount's option string.
	std::vector<std::string> commandLine(const std::string& bubblewrap, const std::string& prefix,
		const std::string& workdir, const std::string& image, int argc, char** argv);

	// The overlay work directory the sandbox uses for `prefix`: `<prefix>.workdir/private`, the same
	// one the kernel's overlayfs uses when this server mounts the prefix itself (see
	// openOverlayWorkDir()). Trailing slashes on the prefix are ignored.
	std::string workDirectoryPath(const std::string& prefix);

	// Makes the work directory the sandbox's overlay needs (`<prefix>.workdir/private`) when it is not
	// there yet: the directory next to the prefix, then `private` inside it, both owned by the
	// invoking user and closed to group and others, which is what the server requires of a work
	// directory (inside the sandbox that user is root). Returns false, after a message on standard
	// error, when they cannot be made or are not directories of that kind.
	bool ensureWorkDirectory(const std::string& prefix);

	// Re-executes this server under bubblewrap, with the marker set. Returns false when bubblewrap
	// could not be run at all (the caller then continues without the sandbox); a bubblewrap that
	// starts and fails to make the sandbox exits this process with its own message, because there is
	// nothing sensible to continue with. The marker is removed again before returning false, so that
	// the caller does not mistake itself for the sandbox's child.
	bool enter(const std::string& bubblewrap, const std::string& prefix, const std::string& workdir,
		const std::string& image, int argc, char** argv);
}

#endif // _DARLINGSERVER_BWRAP_SANDBOX_HPP_
