# Kernel work that throws is dropped, not the server

No script: no guest call is known to make kernel work throw on its own today, so this is checked by hand.

`Thread::kernelAsync()` runs work that belongs to no guest thread on a kernel microthread: timers' callouts, kqchan
work, a process's teardown, and the calls that come from no thread of a process (`dserverdbg`'s debug lists). Without
the fix a throw in such work had no catch on the way up, so `std::terminate` ended darlingserver and every process of
the container. With the fix the work is dropped and the server logs `kernel work threw (<what>); dropped`.

To check it, build darlingserver with `-DDSERVER_TOOLS=ON` and a throw put in for the check, at the top of
`Call::DebugListProcesses::processCall()`, which runs as kernel work:

```cpp
throw std::runtime_error("injected");
```

Then, with the prefix's container running:

```sh
DPREFIX=~/.darling timeout 10 dserverdbg ps    # gets no reply: times out
darling shell /bin/echo still up               # the server still answers
grep 'kernel work threw (injected)' ~/.darling/private/var/log/dserver.log
```

Without the fix darlingserver is gone after the first command (`ps -C darlingserver`).
