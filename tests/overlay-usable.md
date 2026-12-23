<!-- Copyright (C) 2026 Lubos Dolezel -->

# A mounted overlay that cannot be used

Host-only test, no darlingserver build and no root needed. From the repository root:

```sh
tests/run-host.sh overlay_usable [source-root]
```

It runs `overlayIsUsable()`, cut out of `src/darlingserver.cpp`, with errors injected into its calls,
and on real overlays in a new user namespace: one with a new work directory, and one whose work
directory the kernel cannot empty, which it mounts read-only. The second part is skipped where an
unprivileged user cannot mount an overlay. The message and exit status of darlingserver itself, and
a start inside a virtual machine, are not covered.
