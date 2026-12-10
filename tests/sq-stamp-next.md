# dsq_stamp_next takes one turn

`sq-stamp-next.sh` cuts `dsq_stamp_next()` out of `sq/mach-sq.c` and builds it on the host with the real
`include/darlingserver/mach-sq.h`, the shared counter's increments counted:

```sh
tests/sq-stamp-next.sh          # working tree
tests/sq-stamp-next.sh <rev>    # sq/mach-sq.c at <rev>
```

A set's ready-order stamps come from a counter in the task's shared queue region, which the task can write at any
time. Stamps are never 0, and the function went round again whenever an increment gave 0. A task that kept storing
`UINT32_MAX` into the counter could keep the server in that loop, holding the region's lock (`dtape_sq_pset_add()`
calls it when a port joins a set). The test checks that an ordinary stamp is the next number, that the wrap gives no
0, and that with a counter set back to `UINT32_MAX` before every increment the function takes exactly one turn and
still gives no 0. Without the fix that last case goes round until the harness stops it after 1000 turns.
