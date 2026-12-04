# VM_FLAGS_TPRO acceptance and mach_vm_map_external alignment masks

Run on a Linux host with a C compiler (`CC` defaults to `cc`):

```sh
tests/vm-map-tpro-and-mask.sh
tests/vm-map-tpro-and-mask.sh <git revision>
```

The script extracts the `VM_FLAGS_*` block from
`duct-tape/xnu/osfmk/mach/vm_statistics.h` and `dtape_task_map_pages()` and
`mach_vm_map_external()` from `duct-tape/src/memory.c` (working tree, or the
given revision), and builds them against a simulated page allocator.

Covered cases: `VM_FLAGS_TPRO` (0x1000) is part of `VM_FLAGS_USER_MAP` and
`mach_vm_map_external()` accepts it when the maximum protection has read and
write and the current protection has read, and otherwise returns
`KERN_PROTECTION_FAILURE` without reserving anything (as XNU's `vm_map_enter()`
does); the same protections without the flag are accepted; an unknown flag bit
is still rejected
with `KERN_INVALID_ARGUMENT`.

Without the flag the build fails at the `VM_FLAGS_TPRO` check. This does not run
a live server; the page allocator, named-entry and hook functions are stand-ins.
