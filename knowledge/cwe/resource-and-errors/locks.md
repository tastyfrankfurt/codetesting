# Resource and Errors: Locks

Part of `index.md`. CWE-667 improper locking, 764 multiple locks, 765 multiple unlocks,
832 unlock of a resource that is not locked, 833 deadlock, plus 366 race within a thread
and 364 signal handler race until a concurrency family exists.

## Sinks

| Language | Lock calls | Scoped form |
|----------|------------|-------------|
| C/C++ | `pthread_mutex_lock/unlock`, `EnterCriticalSection`, `WaitForSingleObject`, `std::mutex::lock` | `std::lock_guard`, `std::scoped_lock` (takes several locks in a safe order), `std::unique_lock` |
| Java | `ReentrantLock.lock/unlock`, `synchronized`, `Semaphore.acquire/release`, `wait/notify` | `lock(); try { ... } finally { unlock(); }`, `synchronized` blocks |
| C# | `Monitor.Enter/Exit`, `Mutex.WaitOne/ReleaseMutex`, `SemaphoreSlim` | `lock (obj) { }`, `using` on a lock helper |
| Python | `threading.Lock().acquire/release`, `asyncio.Lock` | `with lock:`, `async with lock:` |
| JS/TS | Single thread; `Atomics.wait` and `SharedArrayBuffer` in workers; async mutex libraries | `mutex.runExclusive(...)` |
| Go | `sync.Mutex.Lock/Unlock`, `RWMutex`, channels | `mu.Lock(); defer mu.Unlock()` |
| Rust | `Mutex::lock`, `RwLock`, `parking_lot` | Guards released by `Drop`; deadlock and lock order still possible |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Scoped lock | Release tied to scope exit, so every path unlocks |
| Lock order | A documented global order, or one call that takes all locks (`std::scoped_lock`) |
| Balanced pairs | Each path takes and releases a lock exactly once |
| Shared data under one lock | Every read and write of shared state holds the same lock |

## Unsafe Shapes

1. **Missing unlock on a path.** Juliet bad (667): an early return or exception between
   `lock` and `unlock`. Pattern: `direct`.
2. **Double lock or unlock.** Juliet bad (764, 765, 832): a non-recursive mutex locked
   twice (self-deadlock), unlocked twice, or unlocked when never locked.
3. **Lock order inversion.** Juliet bad (833, Java): thread A takes `x` then `y`, thread
   B takes `y` then `x`.
4. **Unsynchronised shared data.** Juliet bad (366): two threads update one counter or
   pointer without a lock. Juliet bad (364): a signal handler and the main code share
   state. Check-then-act on shared state is the same shape.

## Safe Shapes

- goodG2B: data touched by only one thread, or immutable after start.
- goodB2G: Juliet's good variants lock around the shared update, or use the same order
  in every thread.

## False Positive Traps

- A recursive mutex locked twice by the same thread is allowed.
- Rust and Go race detectors cannot prove absence; but Rust safe code cannot data race.
  Look for logic races and deadlocks there, not torn writes.
- Single-threaded event loops (Node, asyncio) race only across `await` points.
