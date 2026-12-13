# mach_vm_protect of the task's own pages

`protect-host-page.sh` cuts `mach_vm_protect()` out of `duct-tape/src/memory.c`
and builds it on the host. The task is the test process and the caller is
another task (as for a debugger's call): the `task_change_protection` hook
changes this process's protection, as the task's own thread does for
darlingserver. XNU's page (`PAGE_SIZE`, used by `mach_vm_round_page()`) is four
host pages, as on arm64 (16 KiB) on a host with 4 KiB pages; the map's page is
the host's, as in duct-tape.

```sh
tests/protect-host-page.sh          # working tree
tests/protect-host-page.sh <rev>    # memory.c at <rev>
```

A `read(2)` into each page tells which pages the task can still write (`EFAULT`
when it can't), so no signal handler is involved. The test checks:

1. **One page.** Page 5 of eight pages that start at an XNU page boundary is made
   read-only; only page 5 refuses a write (`wwwwwrww`). Before, the range was
   rounded to XNU's page and pages 4-7 all became read-only (`wwwwrrrr`).
2. **Unaligned range.** 16 bytes across the boundary of pages 2 and 3 make those
   two pages read-only, and no others.
3. **Back to writable.** Eight read-only pages, then page 5 made writable again:
   only page 5 is writable (before, pages 4-7).
4. **Maximum.** A call with `set_maximum` changes nothing.

Before this change, the script fails at (1).

In a guest, the same shows with a parent that sets the protection of one page
in its forked child through the child's task port (`task_for_pid()`,
`mach_vm_protect()`): on arm64 with 4 KiB host pages, the child's three
neighbouring pages in the same 16 KiB block lost their write permission too. A
task's protection of its own memory is not affected: that call is handled in
the task itself.
