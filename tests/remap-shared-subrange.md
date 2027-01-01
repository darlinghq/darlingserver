# Shared remap of subranges and adjacent mappings

`remap-shared-subrange.sh` builds the shared remap code from
`duct-tape/src/memory.c` on the host. The shared-entry set is replaced by a sorted
array. The task hooks use Linux mappings in the test process.

```sh
tests/remap-shared-subrange.sh          # working tree
tests/remap-shared-subrange.sh <rev>    # memory.c at <rev>
```

- A two-page remap ends where its source starts. Remapping just the first source
  page must reuse the shared object at offset zero. Writes must be visible
  through the source and both aliases.
- The second page of the shared object is mapped over the start of a new
  two-page allocation and made read-only. Remapping both pages together must
  preserve the original shared object at a nonzero offset, share the anonymous
  second page, and preserve each page's protection.
- A hole in the source must fail before a fixed destination is replaced.
- Failure to place the second piece of an anywhere remap must unmap the full
  reservation, preserve the source, and leave the destination result untouched.
- A one-page shared remap with an alignment mask larger than a page must
  satisfy the mask and retain write sharing.
- A range with inaccessible pages (all of it, or the part not yet committed) can be
  remapped. The pages keep their protection and contents and are shared.
- A protection change while the pieces are being collected makes them be collected
  again with the new protection.
- A protection change while a range with a single protection is copied is kept in
  both views.
- A fixed remap into page 0, shared or copying, is `KERN_INVALID_ADDRESS` and maps
  nothing. A size of zero or one that wraps is `KERN_INVALID_ARGUMENT` there too.
