# A process that ends as it starts to be watched is reported or refused

Runs against an installed Darling, with a guest program (`tests/kqchan-proc-exit-race.c`, built for Darling and given by
path):

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/kqchan-proc-exit-race tests/kqchan-proc-exit-race.sh
```

For 20 s, four threads fork children that end after 0 to 400 us, and add an `EVFILT_PROC` / `NOTE_EXIT` knote for each at
about that time. Each child must either be reported by an event or be refused when it is added; one that is neither within
3 s is lost. The program stops at 5 lost, and the script fails if there is any. Before the fix it stops at 5 on arm64;
after it none are lost.

`refused` counts `ESRCH` and `other-errors` any other error. A libkqueue that answers `EBADF` for a process that is gone
gives `other-errors`, which this test does not fail on.
