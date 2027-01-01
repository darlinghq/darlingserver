# A call of an unknown thread while its process is retired

When the last thread that the server knows of a process is destroyed, a worker retires the process and releases its
task. At the same time the main loop can find the process in the registry, because a call of another of its threads is
next, and create a thread for that. Calls that a dying process left in the server's socket arrive like that.
`Thread::Thread()` takes the process's lock to create the thread, and refuses if the process is dead.

`tests/run-host.sh call_thread_owner` checks what `Call::callFromMessage()` does when the process dies just after the
thread was made.

The other test runs against an installed Darling, with a guest program (`tests/thread-of-dead-process.c`, built for
Darling and given by path; its call number comes from the `darlingserver/rpc.h` generated for the installed server):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/thread-of-dead-process tests/thread-of-dead-process.sh
```

Its processes send their own checkout and then many calls of threads that the server does not know. Without the fix
darlingserver ends with `fatal signal 11 (SEGV) code 1 addr 0xf0` in `dtape_thread_create()`, or with the panic
`os_refcnt: attempted resurrection`, and the container with it. This depends on timing: a run of 20 s does not always
hit it, so the script runs for 120 s (`SECONDS_TO_RUN`).
