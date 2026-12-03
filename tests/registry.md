# Registry registration checks

Host-only test of the real `internal-include/darlingserver/registry.hpp` template;
no server build is needed. From the repository root:

```sh
SANITIZE=undefined bash tests/run-host.sh registry
ASAN_OPTIONS=detect_leaks=0 SANITIZE=address,undefined bash tests/run-host.sh registry
```

In a configured build, use the existing host-test target and CTest registration:

```sh
cmake --build /path/to/build --target dserver_registry_test
ctest --test-dir /path/to/build -R '^darlingserver_registry$' --output-on-failure
```

Pass another source tree as the runner's final argument to use the same fixture
against that tree: `SANITIZE=undefined bash tests/run-host.sh registry /path/to/source`.

The fixture uses small identity-bearing entries and declaration-only Process/Thread
headers. It checks factory scope restoration after return or exception, locking
across Registry instances, nested factory lookups, allocation-failure rollback
and retry, destruction of a rejected factory result after unlocking, and unchanged
duplicate-registration and replacement behavior.

Lock-bypass checks use native threads and a gated 80 ms observation interval;
they do not prove every possible scheduling interleaving. The nested-factory and
destruction checks run in children with two-second alarms. The whole executable
has a 15-second alarm, and CTest adds a 20-second timeout.

These checks cover Registry state, not real Process/task cleanup or guest execution.
Publication assumes nonthrowing identity setters, as in the current Process and
Thread classes. Arbitrary external side effects inside a factory are outside the
Registry rollback guarantee.
