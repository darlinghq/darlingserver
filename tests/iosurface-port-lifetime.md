# An exported IOSurface port keeps the registry entry

Runs against an installed Darling, with a guest program (`tests/iosurface-port-lifetime.c`, built for Darling and
given by path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/iosurface-port-lifetime tests/iosurface-port-lifetime.sh
```

The program registers two surfaces backed by files and exports one of them as two Mach ports through the
Darling-private `__darling_iosurface_create_mach_port`. It checks that:

- an export is refused for a descriptor that is not the registered backing of the surface (`EINVAL`), for an invalid
  or non-file descriptor (`EBADF`, `EINVAL`) and for a surface the caller does not hold (`ENOENT`), and that a refused
  export leaves no use behind;
- each exported port counts as one use (`__darling_iosurface_port_use_count`);
- the surface stays registered after the exporter releases its own hold, so that importing the descriptor of a port
  gives the same surface ID;
- the use of a port ends when the last send right of that port is released, and the surface goes away with the last
  hold.

The registry rules themselves are covered by the host test `iosurface_registry_test.cpp`.
