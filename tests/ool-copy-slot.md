# Out-of-line physical-copy slots

Run on a Linux host with a C compiler (`CC` defaults to `cc`):

```sh
tests/ool-copy-slot.sh          # working tree
tests/ool-copy-slot.sh <rev>    # ipc_kmsg.c and memory.c at <rev>
```

The script cuts `ipc_kmsg_copyin_ool_descriptor()` out of
`duct-tape/xnu/osfmk/ipc/ipc_kmsg.c`, and `vm_map_copyin_common()`,
`vm_map_remove()` and `vm_deallocate()` out of `duct-tape/src/memory.c`, and
builds them on the host. The kernel copy space is an anonymous mapping of the
test process, and the maps use the host's page size, as duct-tape's do.

It copies in one message's worth of physical-copy, non-deallocating regions
(1 byte to 40000 bytes) and checks that each one is copied, takes the next
`round_page(length)` bytes of the copy space, and leaves none of that slot
mapped. It runs once with the XNU page of arm64 (16 KiB, duct-tape's VMAPPLE
configuration) and once with that of x86_64 (4 KiB). A 16 KiB build on a host
with 16 KiB pages has nothing to release; the check still runs.

Before the fix, with 16 KiB XNU pages on a 4 KiB host, every such region
left the last 12 KiB of its slot mapped: `vm_map_copyin()` removes only the
range rounded to the host page. On an arm64 server that was 12 KiB of resident
memory per message, kept for the life of the server.
