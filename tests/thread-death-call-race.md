# A process killed while its threads are in server calls

When a process dies, `Thread::notifyDead()` runs on the server's main loop for each of its threads. A worker can finish
the active call of such a thread at the same time, and then releases the duct-taped thread. `notifyDead()` holds a
reference of its own, because it still has to tell that thread that it is dying.

`tests/run-host.sh thread_death` forces that order with the real functions of `src/thread.cpp`. It needs no build of
darlingserver. Without the reference it prints
`FAIL the duct-taped thread is alive when it is told that it is dying`.

The other test runs against an installed Darling, with a guest program (`tests/thread-death-call-race.c`, built for
Darling and given by path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/thread-death-call-race tests/thread-death-call-race.sh
```

For 20 s it starts processes with eight threads that call the server all the time, and kills each after 5 to 10 ms.
Without the reference darlingserver ends with `fatal signal 11 (SEGV) code 1 addr 0x460` in `dtape_thread_dying()`,
usually within a second, and the container with it.
