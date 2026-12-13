# A signal processed outside an interrupt is refused

No script: libSystem sends `sigprocess` only inside an interrupt, so reaching this needs a call sent by hand.

The emulation's signal handler sends `interrupt_enter`, then `sigprocess`, then `interrupt_exit`.
`Thread::processSignal()` took `_interrupts.top()` without looking: a `sigprocess` with no interrupt entered read and
wrote through `top()` of an empty `std::stack`, which is undefined behaviour (a write into freed or unallocated
memory of the server's, or a crash). Any guest may send the call. With the fix the call answers `EINVAL`
(`Call::Sigprocess` already turns a `std::system_error` into its reply's code) and nothing else changes.

To check it by hand, build a guest program against the generated RPC wrappers (`darlingserver/rpc.h`, with the
emulation's RPC hooks, as libsystem_kernel's own signal code does) that calls `dserver_rpc_sigprocess()` without
`dserver_rpc_interrupt_enter()` first. With the fix it returns `-EINVAL` and `darling shell /bin/echo up` still
answers; without it the server's behaviour is undefined.
