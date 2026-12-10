# A receive on a set stops retrying after a few selections

No script: making every selection a retry takes a guest that rewrites its own shared queue region while the server
reads it, at the right moments, which no test program here does.

A receive on a port set whose members' queues are in the task's shared region (`sq_set_receive()` in
`duct-tape/src/mach_sq.c`) selects the member with the next message (`dsq_set_select()`), which may walk every
member's queue: up to 511 members of 1280 nodes each. A selection that sees the queues change under it answers
`DSQ_RETRY`, and the receive tried again, up to `SQ_ATTEMPTS` (64) times. The region is memory the task can write at
any time, so a task could make every selection a retry and hold the server's thread through 64 full walks on each
receive. With the fix, after `SQ_SET_RETRIES` (4) retries the set leaves the shared mode, as it does when it is empty,
and the receive goes on through XNU's own queues: a hostile task pays only for its own receive, and an honest one
almost never sees more than one retry.

What to look for by hand: with such a guest, `perf top -p <darlingserver pid>` shows the server's time in
`dsq_set_select` bounded to a few selections per receive, where without the fix it stays there.
