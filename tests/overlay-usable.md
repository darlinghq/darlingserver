<!-- Copyright (C) 2026 Lubos Dolezel -->

# Mounting the overlay and checking that it can be used

Host-only test, no darlingserver build and no root needed. From the repository root:

```sh
tests/run-host.sh overlay_usable [source-root]
```

It runs `overlayIsUsable()`, cut out of `src/darlingserver.cpp`, with errors injected into its calls,
and on real overlays in a new user namespace: one with a new work directory, and one whose work
directory the kernel cannot empty, which it mounts read-only. The second part is skipped where an
unprivileged user cannot mount an overlay. The message and exit status of darlingserver itself, and
a start inside a virtual machine, are not covered.

It also runs `mountOverlayfs()`: with injected `mount()` errors it checks the option strings tried, in
order, for the Rootless and Root modes, and on a real overlay in a new user namespace that a new folder
inside a folder of the lower layer can be renamed and that a deleted folder of the lower layer can be
created again. The real overlay needs user xattrs on the temporary directory's filesystem (`TMPDIR`)
and prints `SKIP` without them.

Last, on a real rootless overlay, a folder of the lower layer that is deleted and created again is marked
opaque in `user.*`; `showImageDirectoriesInPrefix()` removes the mark, so that the files a newer lower layer
has there show.

Known limits of `userxattr`, which only the Rootless mode uses:

- A local upper filesystem without user xattrs mounts without an error, and folders still cannot be renamed
  or re-created there.
- The Root mode inside another user namespace (a container) does not use it and has the same problem.
- Each of the two kinds of marks is ignored by a mount that uses the other. After a switch between
  Rootless and Root, or to an older darlingserver, a folder that was deleted and created again can show
  the files of the lower layer again.
