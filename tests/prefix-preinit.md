# Prefix cleanup at container start

Host-only test, no darlingserver build needed. From the repository root:

```sh
tests/run-host.sh prefix_preinit   # or: ctest -R darlingserver_prefix_preinit
```

The test cuts `openDirBelowWalk()`, `openDirBelow()`, `wipeDir()` and `darlingPreInit()` out of `src/darlingserver.cpp`
(`tests/host/extract-static.sh`) and runs them twice on two prefixes in a private directory, one
with a plain `var` and one where `var` is a symbolic link to `private/var`. Files in `/var/tmp`
must survive both starts unchanged (on macOS `/var/tmp` persists across restarts; only `/tmp` is
cleaned), `/var/run` must be empty afterwards, and a symbolic link in `/var/run` that points out of
the prefix must be removed without touching its target.

A symbolic link in place of `private`, `var` or `run` is not followed. Trees whose paths pass 4096
bytes are removed, and one nested 64 levels or more is left. One line reports how many directories
were skipped. A second run
(`ctest -R darlingserver_prefix_preinit_mounts`, exit 77 without unprivileged user namespaces) puts a
tmpfs, bind mounts and a mounted file under `/var/run` and checks that none of them is emptied.
`openat2()` needs Linux 5.6; on an older kernel, under a seccomp filter that denies it, and in an
Android (Bionic) build, `openDirBelowWalk()` opens each directory with `openat()` instead: it
refuses links but does not check for mounts. `darlingserver_prefix_preinit_walk` builds the test
without `SYS_openat2` so the link and depth checks run through that walk (no mounts run).
