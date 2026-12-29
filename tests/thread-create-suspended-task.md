# task_suspend() also holds a thread that is being created

Runs against an installed Darling, with a guest program (`tests/thread-create-suspended-task.c`, built for Darling and
given by path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/thread-create-suspended-task tests/thread-create-suspended-task.sh
```

`task_suspend()` holds each thread that the task has. A thread that joins a suspended task has to be held as well: before
the fix, a thread that checked in just after the suspension ran on, so a debugger that had stopped the process lost
threads it was about to step. The program suspends a child that keeps starting threads, and looks at counters that the
threads increase. The program also runs on macOS.
