# A copy-in whose size wraps is refused

Runs against an installed Darling, with a guest program (`tests/copyin-size-overflow.c`, built for Darling and given
by path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/copyin-size-overflow tests/copyin-size-overflow.sh   # DPREFIX defaults to ~/.darling
```

The program calls `mach_vm_read_overwrite` on its own task twice: from a buffer with a size of 2^64 - 16, and from
an address 4 KiB below the top of the address space with a size of 8 KiB. The script checks that both answer
`KERN_INVALID_ARGUMENT` and that the server still answers afterwards.

`vm_map_copyin_common()` allocates `sizeof(struct vm_map_copy) + len` and copies `len` bytes into it, and `len` is
the caller's 64-bit size. Without the fix a size near 2^64 wraps that sum to a small allocation. For a guest's own
task the copy then goes through `process_vm_readv`, which refuses a length above `SSIZE_MAX`, so both calls answer
`KERN_INVALID_ADDRESS` and nothing is overrun; for the kernel's map (`memmove`) the copy overruns the allocation. So
this is hardening of the size check rather than a crash a guest can cause today: the test tells the two apart by the
answer.
