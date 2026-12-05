# The server's end is logged

Runs against an installed Darling (it stops the prefix's container twice):

```sh
DPREFIX=~/.darling tests/exit-log.sh
```

It starts the container, ends darlingserver with `SIGTERM` and checks that `<prefix>/private/var/log/dserver.log`
gained a `terminated by signal 15 (TERM) code 0 from pid <the script>` line, then does the same with `SIGSEGV` and
checks for `fatal signal 11 (SEGV)` followed by a backtrace. Without the exit logging neither line appears, because
the server's stdout and stderr went to `/dev/null` after it detached and nothing was written at its end.

`SIGSEGV` keeps its default action, so the host may keep a core dump of the server.
