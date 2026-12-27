# Submap info forms of mach_vm_region_recurse

`region-recurse-info.sh` compiles the real `mach_vm_region_recurse()` against XNU's submap info structures
and calls it with each info count. As in XNU's `vm_map_region_recurse_64()`, a count below the short form is
`KERN_INVALID_ARGUMENT`, one below the V0 full form gets the short form, and larger ones get V0, V1 or V2;
the count comes back as that of the form written, and nothing past it is touched.

Before, only the exact short count was filled in, with `share_mode` at the full structure's offset and after
clearing the full structure's 76 bytes in the 48-byte buffer; every other count returned `KERN_SUCCESS` with
no data.

Known limits: swapped-out pages are not counted, so a fully swapped-out region reads 0 resident and 0 dirty.
Mappings with an inode read 0 dirty even if pages were modified: the host count does not separate them.
The residency count is linear for ascending walks (about 5 to 10 us per region) but re-reads the map for any
other order (about 6 to 9 ms per call at 2000 mappings).

    tests/region-recurse-info.sh            # the working tree
    tests/region-recurse-info.sh HEAD~1     # memory.c of another revision
