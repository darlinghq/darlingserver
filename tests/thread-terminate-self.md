# thread_terminate of a process's thread doesn't end the server

Runs against an installed Darling, with a guest program (`tests/thread-terminate-self.c`, built for Darling and given
by path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/thread-terminate-self tests/thread-terminate-self.sh   # DPREFIX defaults to ~/.darling
```

The program starts a thread that calls `thread_terminate(mach_thread_self())` and a thread that sleeps, then calls
`thread_terminate` on the sleeping one, prints whether the first call returned and what the second answered, and
exits. The script checks that the first never returned, that the second was refused (`KERN_NOT_SUPPORTED`), and that
the server still answers afterwards.

Without the fix `thread_terminate` went to the hook that ends the server's own kernel threads, which throws for any
other ("terminate() called on non-kernel thread"), and `std::terminate` ended darlingserver and every process of the
container. Measured under Darling with Apple's crash reporter: CoreSymbolication's thread in ReportCrashService ends
itself this way. With the fix a thread that ends itself waits in the call until its process ends, as XNU's call
never returns (the Linux thread can only be ended from inside itself), and another thread's termination is
refused and logged.
