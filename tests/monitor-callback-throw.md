# A monitor's callback that throws is dropped, not the server

No script: a guest reaches a throwing callback only with descriptors it builds by hand, so this is checked by hand.

The main loop calls each monitor's callback when its descriptor is ready. Without the fix a throw there leaves
`Server::start()` and ends darlingserver, and with it every process of the container. A guest's own descriptors get
there: a kqchan socket that sends a short message, an unknown message number, or one for a thread that has gone.
With the fix the monitor is removed and the server logs `a monitor's callback threw (<what>); the monitor is
dropped`. Should removing it fail too (the callback may have closed its descriptor), that is logged as well.

To check it, build darlingserver with a throw put in for the check, as the first line of the exec listener's
callback in `Call::Checkout::processCall()` (the lambda given to `addMonitor`):

```cpp
throw std::runtime_error("injected");
```

Then, with the prefix's container running:

```sh
darling shell /bin/bash -c 'exec /bin/echo exec done'   # the exec listener's pipe hangs up: the callback throws
darling shell /bin/echo still up                         # the server still answers
grep "a monitor's callback threw (injected)" ~/.darling/private/var/log/dserver.log
```

Without the fix darlingserver is gone after the first command (`ps -C darlingserver`).
