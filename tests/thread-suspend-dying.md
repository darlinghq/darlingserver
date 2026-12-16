# thread_suspend() of a thread that is exiting returns

Runs against an installed Darling, with a guest program (`tests/thread-suspend-dying.c`, built for Darling and given by
path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/thread-suspend-dying tests/thread-suspend-dying.sh
```

The program starts 3000 short-lived threads one after the other. Each publishes its Mach port, and the main thread
suspends it at once, so that it is often suspended while it exits. A thread that is suspended while it exits never parks
(its signals are blocked before it checks out), so before the fix `thread_suspend()` waited for it for ever. The script
prints the line the program prints (how many suspensions succeeded, how many answered `KERN_TERMINATED`, how many
answered something else) and fails when the program does not get to the end. Observed before the fix: a hang on x86_64
and i386; after it: all 3000 iterations return on both.
