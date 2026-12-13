# Concurrency: Signals and Reentrancy

Part of `index.md`. CWE-364 signal handler race condition, 479 signal handler use of a
non-reentrant function, 663 use of a non-reentrant function in a concurrent context,
828 signal handler with functionality that is not asynchronous-safe.

## Sinks

| Language | Handler registration | Unsafe inside a handler | Safe pattern |
|----------|---------------------|-------------------------|--------------|
| C/C++ | `signal`, `sigaction` | `printf`, `malloc`, `free`, `syslog`, `exit` (use `_exit`), locking a mutex, touching non-`volatile sig_atomic_t` globals, `longjmp` out of a handler | Set a `volatile sig_atomic_t` flag and return; handle it in the main loop; `signalfd` or the self-pipe trick |
| C/C++ (threads) | n/a | `strtok`, `localtime`, `gmtime`, `asctime`, `rand`, `getenv` with `setenv`, `readdir` from several threads | `strtok_r`, `localtime_r`, `gmtime_r`, `rand_r` or a per-thread generator |
| Java | `sun.misc.Signal.handle`, shutdown hooks | Shutdown hooks touching shared state without locks | Treat hooks as threads; synchronise |
| C# | `Console.CancelKeyPress`, `AppDomain.ProcessExit`, `PosixSignalRegistration` | Shared state touched from the handler without a lock | Signal a `CancellationToken` |
| Python | `signal.signal` | Handlers run between bytecodes in the main thread; long work or locks taken by interrupted code can deadlock | Set a flag or use `loop.add_signal_handler` |
| JS/TS | `process.on("SIGTERM", ...)` | Runs on the event loop; races only across `await` | Fine in general; drain work before exit |
| Go | `signal.Notify(ch, ...)` | Shared state touched from the receiving goroutine without a lock | Receive on the channel in one goroutine; synchronise |
| Rust | `signal_hook`, `ctrlc` | Raw `libc::signal` handlers calling allocating code | `signal_hook::flag`, `signal_hook::iterator`, setting an `AtomicBool` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Flag only | The handler sets an atomic flag and returns; all work happens in normal context |
| Async-signal-safe list | Only POSIX async-signal-safe calls (`write`, `_exit`, `signal`) inside the handler |
| Blocked during critical sections | `sigprocmask` or `pthread_sigmask` around code that shares state with the handler |
| Reentrant variants | `_r` functions in threads |

## Unsafe Shapes

1. **Shared pointer.** Juliet bad (364): the handler frees or writes a global pointer
   the main code is using. Can become a double free or use after free.
2. **Non-reentrant call.** Juliet bad (479): `printf` or `malloc` in a handler; if the
   signal arrives during the same call in main code, heap or stdio state breaks.
3. **Handler reused for several signals.** One handler registered for `SIGHUP` and
   `SIGTERM` re-entered while running.
4. **Thread-unsafe library call.** `strtok` or `localtime` from worker threads (663).

## Safe Shapes

- goodG2B: no handler is registered, or the handler touches nothing shared.
- goodB2G: Juliet's good handler only sets a `sig_atomic_t` flag; real code uses
  `signalfd`, a self-pipe, or a framework's signal channel.

## False Positive Traps

- `_exit` and `write` are async-signal-safe; `exit` is not.
- Python and Node signal handlers do not run in a true asynchronous context; report
  only deadlocks or shared-state races, not reentrancy of C calls.
- Handlers installed in short CLI tools that exit immediately are `info`.
