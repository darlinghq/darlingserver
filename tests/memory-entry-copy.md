# memory-entry-copy

`mach_vm_map()` with `copy` set gives the caller private memory that starts with the contents a memory entry has at that
time. Later writes to the entry, or to any copy, are not seen by the others.

`memory-entry-copy.c` checks this for one page, 16 pages, 1 MB and 8 MB:

- the entry is written between copies, through the task's memory and through a mapping of the entry;
- a copy is written, and the next one still has the entry's contents;
- ranges inside of the entry, entries for a part of the memory, sizes that are no whole pages;
- a copy is protected, unmapped in part, overwritten with `mach_vm_copy()`, sent in a message, shared by an entry of its
  own, and inherited by `fork()`;
- other tasks make copies, and one is killed with its copy mapped.

These checks only use the public interface and pass on macOS 27.3 (arm64), 26.7.3 (x86_64) and 10.14.4 (x86_64, i386).

With the argument `shared` the program checks how Darling does it: copies of 1 MB to 64 MB have the same memory object
from the second copy on, as long as the contents stay the same. That is not part of the contract.

`memory-entry-copy.sh` runs both:

    DPREFIX=<prefix> PROGRAM=<path inside the prefix> tests/memory-entry-copy.sh
