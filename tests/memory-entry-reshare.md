# A memory entry of the task's memory shares it each time

Runs against an installed Darling, with a guest program (`tests/memory-entry-reshare.c`, built for Darling and given
by path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/memory-entry-reshare tests/memory-entry-reshare.sh
```

The program allocates a page and, three times, makes a read-write memory entry for it with
`mach_make_memory_entry_64()`, maps the entry with `mach_vm_map()`, writes through the mapping and through the page,
and checks that each write shows in the other. Then it unmaps the mapping and releases the entry.

The first entry replaces the task's page with a shared mapping of the entry's object. Before the fix, nothing but
the entry kept that object known to the server, so once the entry and its mapping were gone, the second entry
found an unknown shared mapping and got a snapshot of the page: the second round failed. Now the task's range is
recorded as a shared entry of the task while it maps the object, as for the source of a shared `mach_vm_remap()`.
