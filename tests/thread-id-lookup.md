# Thread ID lookup

Host-only test, no darlingserver build needed. From the repository root:

```sh
tests/run-host.sh thread_id_lookup   # or: ctest -R darlingserver_thread_id_lookup
```

When a guest thread checks in, darlingserver knows its ID in the guest's PID namespace and has to find
its ID in its own namespace. It first tries the IDs just at and above the guest ID plus the difference
seen for the previous thread (`probeThreadByNSID()`), which costs the same however many threads the
process has, and lists the process' threads (`scanThreadByNSID()`) only when that finds nothing.
Listing every thread made creating a thread cost time proportional to the number of threads the
process already had.

The test cuts `readInnermostNSpid()`, `probeThreadByNSID()` and `scanThreadByNSID()` out of
`src/thread.cpp` (`tests/host/extract-static.sh`) and runs them against a child process with six
parked threads. Where user namespaces are allowed the child runs in a new PID namespace, so its
threads have other IDs there, as guest threads do. It checks that the probe finds each thread at the
predicted ID and at the end of its window, but not below the prediction or past the window; that the
scan finds a thread far from the prediction and leaves out the IDs the probe tried; that both skip a
registered thread and find nothing for an unused ID.
