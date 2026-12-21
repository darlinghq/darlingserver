# Blocking work beside the call loop

Run `CXX=clang++ tests/run-host.sh blocking_offload`, or build and run
`darlingserver_blocking_offload` with CTest.

The test compiles `Thread::runBlocking()` and the scheduler, suspension and
resumption functions from `src/thread.cpp`, with the real work queue from
`internal-include/darlingserver/workers.hpp`. One thread stands in for the
server's main loop and runs each call inline when the queue is idle, as
`Server::start()` does. The calls are stand-ins.

It checks that:

- fast calls arriving while another call does 400 ms of blocking work finish
  within 100 ms of their arrival (with the work done in the call, the first of
  them waits about 400 ms);
- the work's results, and what it throws, come back to the call, and outside a
  microthread the work runs in place;
- an interrupt_enter handled while the call waits for its work resumes the
  call, which goes back to waiting, and the call and then the interrupt finish
  once the work is done;
- blocking work of another call runs while earlier blocking work can't finish
  (with one blocking worker, as before, it waited for the earlier work).

`BENCH="<seconds> [calls]"` also prints the latency of fast calls arriving
every millisecond during a slow call of that many seconds, with the work done
in the call and through `runBlocking()`.

Like `microthread_migration`, it runs without sanitizers, because it switches
real stacks.
