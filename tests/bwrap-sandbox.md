# The optional bubblewrap sandbox

Host-only test, no darlingserver build and no root needed. From the repository root:

```sh
tests/run-host.sh bwrap_sandbox
```

It compiles the unchanged `src/bwrap-sandbox.cpp` and `src/run-mode.cpp` and runs them as the current
user in a private temporary directory. It checks:

- which settings ask for the sandbox: `DARLING_BWRAP` set to a true value *and* the rootless mode in
  effect, and neither of them alone;
- the marker that tells the server inside the sandbox that it is one, and that it is read from the
  environment the server sets;
- where bubblewrap is looked for: a directory with none, no PATH at all, an empty one, a relative
  component (skipped), a `bwrap` of the user's own (never used), a root-owned file that is not
  executable (never used), and the host's own `/usr/bin/bwrap` when it is installed;
- the work directory the sandbox's overlay needs: `<prefix>.workdir/private` next to the prefix
  (trailing slashes ignored), made with mode 0700 when it is missing, made again without complaint,
  and refused when group or others can write it or when a file is in its place;
- the command line bubblewrap is run with: the user namespace, the ids, the one capability the server
  needs, the host's file system, the overlay (image below, prefix above, the work directory), `--`, and
  then this server with its own arguments unchanged; that the prefix is a single argument (so spaces,
  commas and colons in it need no escaping); and that the PID namespace and `/proc` are left alone and
  the container is not killed with the process that started it;
- the mode a sandbox child is classified as: `Rootless`, from the fact that its user namespace maps
  one id (id 0 of the namespace the sandbox was made in) while its parent is in another one, and that
  the same facts without that are `Root` - as they were before this change, which is what the test
  that came with it showed.

## Running the sandbox for real

With bubblewrap installed, the command line the server builds can be run by hand: give it a prefix, a
work directory (the test above makes one) and a system image, and let a stand-in take the place of
darlingserver. Inside a user namespace, as the rootless mode is:

```sh
mkdir -p /tmp/sandbox/image /tmp/sandbox/prefix /tmp/sandbox/prefix.workdir/private
echo from-the-image  > /tmp/sandbox/image/only-in-image.txt
echo from-the-prefix > /tmp/sandbox/prefix/only-in-prefix.txt
unshare -Urm --propagation slave bwrap \
    --unshare-user --uid 0 --gid 0 --cap-add CAP_SYS_ADMIN \
    --bind / / --dev-bind /dev /dev \
    --overlay-src /tmp/sandbox/image \
    --overlay /tmp/sandbox/prefix /tmp/sandbox/prefix.workdir/private /tmp/sandbox/prefix \
    -- sh -c 'echo "uid=$(id -u) map=$(cat /proc/self/uid_map)"; \
              cat /tmp/sandbox/prefix/only-in-image.txt /tmp/sandbox/prefix/only-in-prefix.txt; \
              mount -t tmpfs tmpfs /mnt && echo "can mount"; \
              echo x > /dev/null && echo "/dev/null is writable"'
```

`--dev-bind /dev /dev` is not optional: a plain `--bind / /` mounts with `MS_NODEV`, and then
nothing in the container can open `/dev/null` - which is what running this command line showed
before the option was added to `commandLine()`.

The merged prefix holds both files, the process is uid 0 in a namespace that maps one id, and the
mounts the server still makes itself (its private `/dev/shm`, the guest's procfs, launchd's PID
namespace) work because the sandbox keeps `CAP_SYS_ADMIN` in that namespace.
