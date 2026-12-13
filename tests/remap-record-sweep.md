# Shared entries of unmapped memory

`remap-record-sweep.sh` cuts `mach_vm_remap_external_shared()` and the
shared-entry functions it uses (`dtape_map_insert_shared_entry()`,
`dtape_map_find_shared_entries_locked()`, `dtape_map_sweep_shared_entries()`,
`dtape_map_shared_object_mapped()`) out of `duct-tape/src/memory.c` and builds
them on the host. The shared-entry tree is replaced by a sorted array. The task
is the test process: the region hooks read `/proc/self/maps`, and descriptors are
identified with `fstat()`, as the `fd_identity` hook does. XNU's page
(`PAGE_SIZE`, used by `mach_vm_round_page()`) is four host pages, as on arm64
(16 KiB) on a host with 4 KiB pages; the map's page is the host's, as in
duct-tape.

```sh
tests/remap-record-sweep.sh          # working tree
tests/remap-record-sweep.sh <rev>    # memory.c at <rev>
```

A shared (`copy == FALSE`) remap puts a shared entry for the source and one for
the copy in the map; each holds the memfd behind them. The server is not told
when the task deallocates either one. The test checks:

0. **One page.** A remap of the second host page of an XNU page shows that page
   and leaves the first one private, with a one-page shared entry. Before, the
   remap rounded to XNU's page: it replaced all four host pages with a shared
   mapping and returned a copy of the first one.
1. **Churn.** 1000 times, a new page is shared with a remap, then the page and the
   copy are unmapped. Every page and copy gets an address of its own, so only
   the check of all entries (on an insert that doubles the count) can drop the
   old ones. At most 64 entries and 64 memfds may be left. Before the sweep, all
   2000 entries and 1000 memfds stay until the task dies.
2. **Live entries stay.** A page that stays shared through the churn keeps both
   of its entries, and another remap of it still shares the same object.
3. **Reused address.** A page is shared and unmapped, new memory is mapped at the
   same address, and that memory is remapped. The copy must show the new
   memory and write through to it. Before the sweep, the old entry at that
   address is taken for the new memory (the "existing shared entry" path), and
   the copy shows the old object.
4. **Same address in the target.** A remap whose copy lands where an unmapped copy
   was must record the new object there. Before, the insert found the old entry
   at that address, kept it, and leaked the new one (with its memfd, past the
   task's death).

Before this change, the script fails at (0) (the copy reads the first page).
Removing one of the four parts of the change alone (rounding to the map's page,
the check of all entries, the check of the looked-up range, replacing an entry
at the same address) fails (0), (1), (3) or (4) respectively.

Server and task share one address space here, so the test never leaves a hole at
an address it chose: the server's staging mapping of the next remap could be
placed in it. It replaces mappings with `PROT_NONE` memory instead, and keeps
every page it remaps in reserved memory aligned to XNU's page, so that a remap
that rounds to XNU's page stays in memory the test owns.
