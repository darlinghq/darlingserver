# Memory entries for ranges that several mappings back

Runs against an installed Darling, with a guest program (`tests/memory-entry-ranges.c`, built for Darling and given by
path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/memory-entry-ranges tests/memory-entry-ranges.sh
```

`mach_make_memory_entry_64()` used to answer `KERN_NOT_SUPPORTED` when the host has more than one mapping in the range:
after an `mprotect()` or `mlock()` of a part of it, or when a part is shared already. `xpc_shmem_create()` then returns
NULL. The program checks:

- **A mirrored ring buffer.** One header page, then the same four pages mapped twice in a row with `mach_vm_remap()`. An
  entry made with `MAP_MEM_VM_SHARE` covers all nine pages: each write shows on the other side, a write in one half of the
  ring shows in both halves, a copy of the entry is private, and the entry outlives the range.
- **Parts with different rights.** With `MAP_MEM_VM_SHARE`, every part has to grant what is asked for
  (`KERN_PROTECTION_FAILURE` otherwise), and `VM_PROT_IS_MASK` leaves what all of them grant. The range keeps its rights.
- **No flag.** The entry stands for the first mapping only, and the returned size says so.
- **`MAP_MEM_VM_COPY`.** The entry has the contents of the whole range, and later writes don't change it.

The rules come from XNU's open source (`mach_make_memory_entry_internal()` in `osfmk/vm/vm_user.c`, and
`vm_map_remap_extract()` in `osfmk/vm/vm_map.c`): with `MAP_MEM_VM_SHARE` the entry holds a list of map entries; without
it, `vmkf_copy_single_object` ends the range with the first one.

An entry with several parts holds the object of each part. It can't be the parent of another entry
(`KERN_INVALID_ARGUMENT`), which XNU doesn't support either.
