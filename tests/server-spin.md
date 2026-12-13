# When the main loop looks for the next call

Runs against an installed Darling (it restarts the prefix's container twice) and needs darling-xnu's
`darling/tests/dserver-rpc-spin.c` built for the guest:

```sh
DPREFIX=~/.darling tests/server-spin.sh <host path of the dserver-rpc-spin binary>
```

It counts the voluntary context switches of darlingserver's main thread (one per sleep in `epoll_wait`) while the
program makes 20000 calls back to back, then 1000 calls 2 ms apart, and again 20000 back-to-back calls with
`DSERVER_SPIN_US=0` given to the launcher. The loop must sleep for fewer than half of the back-to-back calls, about
twice per isolated round (it must not keep looking after an isolated call), and about once per call with
`DSERVER_SPIN_US=0`. The last check also fails when the launcher does not pass `DSERVER_SPIN_US` on to the server.
