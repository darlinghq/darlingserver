# A guest built from another tree is refused

darlingserver, mldr and libsystem_kernel each compile the output of `scripts/generate-rpc-wrappers.py`. A call's
number is a hash of its name and parameters; checkin stays number 1 and carries its hash in an `abi` field. The
server kills a guest that sends another checkin, and logs why in `dserver.log`. When that guest is launchd, the
server's watch on launchd then ends the session and the launcher reports it. After checkin, a call with a number the
server does not have is answered with `ENOSYS`.

Host-only tests, no darlingserver build needed. From the repository root:

```sh
tests/run-rpc-abi.sh                  # the generator's call numbers and the generated checkin wrapper
tests/run-host.sh call_foreign_guest  # the server's rejection (real callFromMessage, stand-in types)
```

Both take a source tree as last argument. `call_foreign_guest` uses the hand-written call numbers and checkin
layout of `tests/host/call_stubs.hpp`, so it does not check the generated ones.

Every program that carries a copy of the RPC client (mldr, libsystem_kernel, dyld, dserverdbg) has to come from the
same source as the server: rebuild all of Darling from one source.

Not covered:

- an earlier server with a new mldr: the server says nothing and mldr prints a message; for launchd, whose stderr
  is `/dev/null`, the launcher of a server that does not watch launchd yet times out after 60 s;
- an earlier server and mldr with a new libsystem_kernel;
- a new darlingserver and mldr with an older libsystem_kernel or dyld: checkin passes, later calls are answered
  with `ENOSYS`;
- layouts written by hand, among them the call and reply headers, `rpc-supplement.h`, `rpc-ring.h` and the kqchan
  messages;
- a call whose signature stays the same while its meaning changes.
