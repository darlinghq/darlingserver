# A signal or a death during an uninterruptible wait

A server call that finds the lock of a task taken pauses for 10 to 1000 microseconds (`mutex_pause()`) and tries again.
That is an uninterruptible wait (`THREAD_UNINT`): it ends with its timeout, and the caller relies on that. A signal to
the calling thread (`dtape_thread_sigexc_enter()`) or its death (`dtape_thread_dying()`) leaves such a wait alone and
interrupts the next interruptible wait of the call instead.

Guest calls reach three other such waits, which end with a wakeup:

- Two of them wait for another thread to finish growing a table of port names or of vouchers. That thread doesn't wait
  for an event meanwhile.
- The third is in `ksyn_wqfind()`, for an address that is used as a process-shared mutex and as another kind of lock at
  once. It ends when the calls that use the address as the mutex are done, as in XNU. The death of a process ends its own
  calls, so it cannot keep its other threads there.

The timer or the wakeup can come while the thread runs, between the signal or the death and the moment when it waits
again. The wait has to end then as well.

`tests/run-host.sh uninterruptible_wait` forces each of these orders with the real functions of `duct-tape/src/thread.c`
and `mutex_pause()`. It needs no build of darlingserver.

The other test runs against an installed Darling, with a guest program (`tests/uninterruptible-wait.c`, built for
Darling and given by path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/uninterruptible-wait tests/uninterruptible-wait.sh
```

Half of its threads start threads, which holds the lock of the task, and the others make calls that need it; all of them
get signals. If the wait is ended early, darlingserver ends with
`locks.c:794 Assertion failed: wait_result == THREAD_TIMED_OUT`, and the container with it. This depends on timing and
needs several free processor cores; one run often misses it, so the script does 30. They last only 5 s each, because an
i386 program that starts so many threads runs out of address space after about 10 s.

For a death during the wait, `tests/thread-death-call-race.c` reaches the same assertion when it runs with 32 threads
(`thread-death-call-race 20 32`), in about one run of 10.
