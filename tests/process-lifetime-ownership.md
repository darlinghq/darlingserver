# Process lifetime descriptor ownership

The existing constructor and Call factory fixtures check ownership of the
process-lifetime descriptor using the production `FD` wrapper, native pipes and
pidfds, and allocation-failure injection.

```sh
SANITIZE=undefined sh tests/run-host.sh process_fork_architecture
SANITIZE=undefined sh tests/run-host.sh call_fork_checkin
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh process_fork_architecture
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined sh tests/run-host.sh call_fork_checkin
```

The checks cover allocation failure after Message descriptor extraction, failure
allocating the shared descriptor owner for either a supplied pipe or a new pidfd,
successful transfer without duplication, and descriptor closure on later
constructor failure or a simulated monitor failure. Independent caller
descriptors remain open. The existing architecture and parent-selection checks
remain in place.

Both fixtures include the selected production bodies without rewriting them.
An optional second argument to `tests/run-host.sh` selects another source tree;
the constructor fixture adapts its declaration to either the raw-int or owning
`FD` signature. Leaked descriptors on an unfixed source tree are closed after
recording the failed assertions, keeping subsequent checks independent.

These tests require Linux `/proc` and `pidfd_open`. They use stand-ins for other
Process members, the registry, Message, and duct-tape task operations. They verify
descriptor ownership, not real task cleanup, monitor rollback, or guest
execution. ASan leak detection is disabled in the commands above; native
descriptor validity and counts are checked explicitly.
