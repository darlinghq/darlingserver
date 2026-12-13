# A long debug list doesn't block the server

Runs against an installed Darling, with `dserverdbg` built (`-DDSERVER_TOOLS=ON`) and a guest program that holds
many ports (`tests/debug-list-ports.c`, built for Darling and given by path):

```sh
DPREFIX=~/.darling MANYPORTS=/path/in/the/prefix/manyports tests/debug-list-ports.sh   # DPREFIX defaults to ~/.darling
```

It starts the guest program, which allocates 5000 receive rights and waits, lists its ports with `dserverdbg
lsport <pid>`, and checks that the listing has every port and that the server still answers afterwards
(`dserverdbg ps`).

Without the fix the server's only thread blocks for good: the list was written into a fresh pipe before the reply
that hands the reader its end, and a pipe holds 64 KiB, about 2,700 entries. Measured on arm64 Linux: the server
stayed in `anon_pipe_write` (its `/proc/<pid>/task/*/wchan`) and the whole container stopped answering. With the fix
all 5,013 ports were listed (5,000 and the process's own), and the server went on.
