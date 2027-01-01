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
with `KERN_INVALID_ARGUMENT`; a 4 GiB alignment mask trims the reservation on
both sides; a mask that is not 2^k - 1 still yields an address with
`address & mask == 0` and frees the slack; masks that overflow the reservation
size (all ones, bit 63, a size that cannot fit in the map) and a size that
overflows the page count return an error without reserving anything;
`VM_FLAGS_FIXED` rejects an address that violates the mask with `KERN_NO_SPACE`;
a fixed address in page 0 is
`KERN_INVALID_ADDRESS` and maps nothing; a failed fixed map releases the whole reservation; a named entry maps or copies
with a mask.

Before this change the build fails at the `VM_FLAGS_TPRO` check, and the
overflow and fixed-address cases fail. This does not run the rest of
`mach_vm_map_external()`'s callers or a live server; the page allocator,
named-entry and hook functions are stand-ins.
