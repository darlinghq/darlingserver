# Code-signing reads of an image don't stop the server

Runs against an installed Darling, with a host helper (`tests/cs-image-read-fuse.c`, needs fuse3) and a guest
executable given by its host path:

```sh
cc -o /tmp/cs-image-read-fuse tests/cs-image-read-fuse.c $(pkg-config --cflags --libs fuse3)
DPREFIX=~/.darling HELPER=/tmp/cs-image-read-fuse IMAGE=/usr/local/libexec/darling/bin/echo \
	tests/cs-image-read-blocking.sh
```

The helper mounts a FUSE file system with one file, a copy of `IMAGE`. Reads made by darlingserver itself are
held (for at most 30 seconds) until the script releases them; this stands in for a disk image mounted by a guest
process (`darling-dmg-mount`), which can't answer a read while it waits for the server. The script runs the
executable from that file system, waits until the server reads it to register its code signature, and then
runs another guest program. That program must finish within 15 seconds, while the read is still held, and the
held executable must run once released.

Before the image reads of the code-signing calls (`cs_register_image`, `cs_register_launch_image`,
`cs_verify_image`, `cs_verify_simulator_loader`) were moved beside the call loop, the other program waited for
the held read; with a guest file system server, which itself waits for the server, the server stopped for good
(observed while an iOS Simulator runtime volume was mounted). Blocking work can also be held up by other
blocking work that is stuck; the host test `blocking_offload` covers that part.
