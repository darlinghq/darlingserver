# memory-entry-copy

`mach_vm_map()` with `copy` set gives the caller private memory that starts with the contents a memory entry has at that
time. Later writes to the entry, or to any copy, are not seen by the others. An entry made with `MAP_MEM_VM_COPY` holds
a copy of the task's memory as of that call.

`memory-entry-copy.c` checks this for one page, 16 pages, 1 MB and 8 MB:

- the entry is written between copies, through the task's memory and through a mapping of the entry;
- a copy is written, and the next one still has the entry's contents;
- ranges inside of the entry, entries for a part of the memory, sizes that are no whole pages;
- a copy is protected, unmapped in part, overwritten with `mach_vm_copy()`, sent in a message, shared by an entry of its
  own, and inherited by `fork()`;
- other tasks make copies, and one is killed with its copy mapped;
- entries with copies of the same memory are made one after another, while the memory stays the same, changes once, and
  changes each time;
- a copy is copied on with `mach_vm_copy()`: whole, in part, after it was written, to and from any address, to memory that
  can't be written, to shared memory, to an overlapping range, and to memory that children don't inherit or share;
- entries are made for memory that was itself copied with `mach_vm_copy()`: after the source or the copy was written,
  unmapped or replaced, for a copy of a copy, and for memory that is such a copy in part only;
- an entry with a copy of read-only memory can still be mapped writable (a quirk).

These checks only use the public interface and pass on macOS 27.3 (arm64), 26.7.3 (x86_64) and 10.14.4 (x86_64). The ones
for memory copied with `mach_vm_copy()` were only run on 27.3.

With the argument `shared` the program checks how Darling does it: from the second one on, entries with copies of the
same 1 MB to 16 MB have one memory object, as long as the contents stay the same, also when a task does this for a few
ranges in turn, has moved the contents, or makes a new copy with `mach_vm_copy()` for each entry. `mach_vm_copy()` of
such a copy shares it too. That is not part of the contract.

`memory-entry-copy.sh` runs both:

    DPREFIX=<prefix> PROGRAM=<path inside the prefix> tests/memory-entry-copy.sh
