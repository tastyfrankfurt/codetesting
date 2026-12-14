# Concurrency: Thread API Misuse

Part of `index.md`. CWE-572 call to `Thread.run()` instead of `start()` and 383 direct
use of threads in managed containers. Also covers fire-and-forget work whose errors and
ordering are lost, because the same review step finds it.

## Sinks

| Language | Misuse | Correct form |
|----------|--------|--------------|
| Java | `thread.run()` (runs in the caller, no concurrency), `new Thread(...)` inside a servlet or EJB (383), `ExecutorService` never shut down | `thread.start()`, container-managed executors (`ManagedExecutorService`), `try-with-resources` on executors (Java 21) |
| C# | `new Thread` in ASP.NET request code, `async void` methods, `Task.Run` without awaiting or observing exceptions | `IHostedService`, `BackgroundService`, awaited tasks |
| Python | `threading.Thread(target=f()).start()` (calls `f` immediately), daemon threads doing writes at exit, threads started per request without a bound | `target=f`, `concurrent.futures` pools with `max_workers` |
| JS/TS | Promises not awaited inside request handlers, worker threads spawned per request | `await`, `Promise.allSettled`, a bounded queue |
| Go | Goroutines started per request with no bound or cancellation, `sync.WaitGroup.Add` inside the goroutine | `errgroup` with a limit, `context` cancellation, `Add` before `go` |
| C/C++ | `pthread_create` result unchecked, threads neither joined nor detached, `std::thread` destroyed while joinable (calls `std::terminate`) | Join or detach every thread; `std::jthread` |
| Rust | `std::thread::spawn` per request without a bound; `JoinHandle` dropped so panics are lost | Thread pools (`rayon`, `tokio::task::JoinSet`), joining handles |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Correct start | The API that runs work on a new thread is called |
| Managed lifecycle | Threads come from a bounded, container-managed or framework pool and are joined or observed |
| Error propagation | Results and exceptions of background work are awaited or logged |

## Unsafe Shapes

1. **run instead of start.** Juliet bad (572): `t.run()` executes on the caller's
   thread. Usually a logic bug; a security issue when the code relies on a timeout or a
   separate privilege context.
2. **Threads in a container.** Juliet bad (383): `new Thread` in a servlet bypasses the
   container's security context and lifecycle.
3. **Unbounded spawning.** A thread or goroutine per request with no cap is also
   exhaustion; note it for resource-and-errors (`exhaustion.md`).
4. **Lost failure.** Background work that enforces a security step (audit write,
   revocation) runs fire-and-forget; a failure is never seen.
5. **Loop variable by address (CASTLE 362).** `pthread_create(&t[i], 0, fn, &i)` in a
   loop: every thread reads `i` while the loop changes it, so two threads can see the
   same value. Pass the value (`(void *)(intptr_t)i`) or a per-thread copy.
6. **Lock result ignored.** `pthread_mutex_trylock`, `timedlock`, or a lock on an
   error-checking or robust mutex can fail; code that ignores the result runs the
   critical section unprotected. Plain `pthread_mutex_lock` on a default mutex rarely
   fails: `low` unless the mutex type or a trylock makes failure normal.

## Safe Shapes

- goodG2B: the work never needed a new thread.
- goodB2G: Juliet calls `start()`; real code submits to a managed, bounded executor and
  observes the result.

## False Positive Traps

- `run()` called deliberately in tests or by an executor implementation is fine.
- Desktop and CLI programs may use raw threads; 383 is about managed containers.
