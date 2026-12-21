# Socket path length

Host-only test, no darlingserver build and no root needed. From the repository root:

```sh
tests/run-host.sh socket_path_length [source-root]
```

darlingserver binds `<prefix>/.darlingserver.sock`. `sockaddr_un.sun_path` holds 107 bytes plus the
terminator; `strncpy()` used to cut a longer path silently, `bind()` created the socket under the cut
name and `chmod()` of the full name failed with "Failed to set socket permissions: No such file or
directory", which aborted the server. `main()` in `src/darlingserver.cpp` now calls
`DarlingServer::checkSocketPathLength()` before any work on the prefix (before `pinPrefix()`, the
overlay or copy step, `darlingPreInit()` and the launchd spawn), prints the error, which names the path,
its length and the limit, and exits 1. The call site is checked by review, since `main()` is not unit-testable.

The test cuts `checkSocketPathLength()` out of `src/server.cpp` (`tests/host/extract-static.sh`) and
checks paths of 106 and 107 bytes (accepted, and 107 binds under its full name) and 108 bytes (refused,
with path, length and limit in the message). Against the revision before the change the function does
not exist and the test does not build.
