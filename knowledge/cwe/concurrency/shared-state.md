# Concurrency: Shared State

Part of `index.md`. CWE-362 concurrent execution with improper synchronisation, 366 race
within a thread, 543 singleton without synchronisation, 567 unsynchronised shared data,
609 double-checked locking, 820 missing synchronisation, 821 incorrect synchronisation.

## Sinks

The sink is a read-modify-write or check-then-act on state another path can change.

| Language | Shared state and racy shapes | Safe forms |
|----------|------------------------------|------------|
| C/C++ | Globals and statics written from `pthread_create` workers; `if (!p) p = malloc(...)` lazy init; non-atomic `count++` | `std::atomic`, `std::mutex` with `lock_guard`, `std::call_once`, function-local statics (C++11) |
| Java | Static or servlet instance fields (servlets are shared across requests), lazy singletons, `HashMap` shared by threads, double-checked locking without `volatile`, `SimpleDateFormat` statics | `synchronized`, `volatile` on the DCL field, `AtomicInteger`, `ConcurrentHashMap.compute`, holder-class idiom, `enum` singletons |
| C# | Static fields in ASP.NET controllers or services registered as singletons, `Dictionary` shared across requests, lazy init by hand | `lock`, `Interlocked`, `ConcurrentDictionary.GetOrAdd`, `Lazy<T>` |
| Python | Module globals updated by threads or by `asyncio` tasks across `await`; Django or Flask globals in threaded servers | `threading.Lock`, `asyncio.Lock`, `queue.Queue`, DB transactions with row locks |
| JS/TS | Module-level state mutated across `await` in request handlers; `SharedArrayBuffer` without `Atomics` | Keep state per request; `Atomics`; DB-level atomic updates |
| Go | Maps and slices shared by goroutines (maps panic on concurrent write), captured loop variables in goroutines before Go 1.22 | `sync.Mutex`, `sync.Map`, channels, `sync.Once`, `atomic` package; the race detector in tests |
| Rust | Safe Rust prevents data races; logic races remain across `Mutex` sections and in `unsafe` or `static mut` | `Mutex`, `RwLock`, atomics, `OnceLock`, holding one guard across the whole check-then-act |
| Stored data | `SELECT balance` then `UPDATE balance = new` in two requests; check coupon unused, then mark used | `UPDATE ... SET balance = balance - x WHERE balance >= x`, `SELECT ... FOR UPDATE`, unique constraints, idempotency keys |

## Sanitisers

| Guard | Notes |
|-------|-------|
| One critical section | The check and the act happen under the same lock or transaction |
| Atomic operation | Compare-and-set, atomic increment, conditional `UPDATE`, unique index |
| No sharing | Thread-local or request-scoped state; immutable after construction |

## Unsafe Shapes

1. **Unlocked increment.** Juliet bad (366): two threads run `count++` on a global.
   Pattern: `direct` plus concurrency.
2. **Servlet or singleton field.** Juliet bad (567): a request handler stores
   per-request data in a shared field; another request reads it. Can leak one user's
   data to another.
3. **Lazy init race.** Juliet bad (543, 609): `if (instance == null) instance = new X()`
   without a lock, or double-checked locking without `volatile`.
4. **Check-then-act across requests.** Balance, stock, coupon, invite or rate-limit
   checks read, then written in a later statement. Two parallel requests both pass.
5. **Lock on the wrong object.** `synchronized (new Object())`, locking a value that is
   reassigned, or two code paths guarding one field with different locks (821).

## Safe Shapes

- goodG2B: the data is local to one thread or request.
- goodB2G: Juliet wraps the update in a lock or `synchronized`; real code makes the
  check and act one atomic statement or one locked section.

## False Positive Traps

- Fields written once at start-up, before threads start, then only read, are safe.
- Per-request objects in frameworks that create a new controller per request are not
  shared. Check the framework's lifetime (Spring beans are singletons by default).
- Benign races on statistics counters are `info`.
