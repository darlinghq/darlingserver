# A call that throws ends its process, not the server

No script: no guest program reaches a throwing call through libSystem's own calls, so this is checked by hand.

Without the fix, a call whose `processCall()` throws has no catch on the way back to the top of its microthread, so
`std::terminate` ends darlingserver, and with it every process of the container. A guest can get there on its own
by sending a call by hand: a `checkout` whose exec listener descriptor is a regular file, which epoll refuses
(`Server::addMonitor` throws `EPERM`). Apple's crash reporter, run under Darling, reached such throws within a few
boots.

With the fix the calling process is ended (`SIGKILL`) and the server logs
`<thread>: a call threw (<what>); its process is ended, not the server`. The reply isn't made up: each call's reply
has its own shape, and one may already have been sent.

To check it, build darlingserver with a throw put in for the check, at the top of the exec branch of
`Call::Checkout::processCall()` (taken when a Darling process execs a program that isn't Mach-O):

```cpp
if (_body.exec_listener_pipe >= 0 && !_body.executing_macho) throw std::runtime_error("injected");
```

Then, with the prefix's container running:

```sh
darling shell /bin/bash -c 'exec /Volumes/SystemRoot/bin/true'; echo "exit $?"   # the shell is killed
darling shell /bin/echo still up                                                 # the server still answers
grep 'a call threw (injected)' ~/.darling/private/var/log/dserver.log
```

Without the fix the first command never gets an answer and darlingserver is gone (`ps -C darlingserver`).
