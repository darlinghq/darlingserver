# A thread whose work throws ends its process, not the server

No script: the throw a guest can cause here depends on the timing of an interrupt, so this is checked by hand.

`Server::_worker()` runs a thread's `doWork()`. Without the fix a throw there had no catch: `std::terminate` ended
darlingserver, and with it every process of the container. A guest gets there when an interrupt (a signal) is
entered while an interrupted call is resumed and blocks again: `doWork()` throws "Thread has both a pending call
and a pending continuation". With the fix the thread's process is ended (`SIGKILL`) and the server logs
`<thread>: its work threw (<what>); its process is ended`. (After that throw the thread's own lock is still held,
but the thread's process is gone; that path wants its own fix.)

To check it, build darlingserver with a throw put in for the check, at the top of `Thread::doWork()`, for one
program only:

```cpp
if (auto p = process(); p && p->executablePath().find("worker-throw-victim") != std::string::npos) throw std::runtime_error("injected");
```

Then, with the prefix's container running, copy any program to a name that matches and run it:

```sh
cp ~/.darling/bin/echo ~/.darling/tmp/worker-throw-victim
darling shell /tmp/worker-throw-victim hi; echo "exit $?"   # the program is killed
darling shell /bin/echo still up                            # the server still answers
grep 'its work threw (injected)' ~/.darling/private/var/log/dserver.log
```

Without the fix darlingserver is gone after the victim runs (`ps -C darlingserver`).
