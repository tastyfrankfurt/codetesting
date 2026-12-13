# Resource and Errors: Exceptions and Assertions

Part of `index.md`. CWE-390 error detected without action, 391 unchecked error
condition, 396 catch of a generic exception, 397 throw of a generic exception, 248
uncaught exception, 755 improper handling of exceptional conditions, 617 reachable
assertion.

## Sinks

| Language | Shapes to look for |
|----------|--------------------|
| Java | `catch (Exception e) {}`, `catch (Throwable t)`, `throws Exception` on public APIs, `catch` that returns `true` or a default user, `assert` used for input checks (disabled by default) |
| C# | `catch {}`, `catch (Exception) { }`, `throw new Exception(...)`, `Debug.Assert` for validation |
| Python | `except: pass`, `except Exception: pass`, `except BaseException`, `assert` on user input (removed under `-O`), `contextlib.suppress(Exception)` |
| JS/TS | `catch (e) {}`, `.catch(() => {})`, unhandled promise rejections, `process.on("uncaughtException", () => {})` that keeps running |
| Go | `if err != nil { }` empty, `recover()` that swallows and continues, `panic` on input |
| C/C++ | `catch (...) {}`, `assert(input_ok)` compiled out with `NDEBUG` or crashing the service when reachable, `abort()` on input |
| Rust | `.unwrap()` and `.expect()` on input-derived `Result` or `Option` in a server (panic is a DoS), `catch_unwind` that continues, `assert!` on input |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Specific catch | Catch the exceptions the block can raise and handle each one |
| Fail closed | On error the request is rejected and the protected action does not run |
| Logged and surfaced | The error is logged (without secrets) or rethrown with context |
| Real validation | Input checks are `if` statements that reject, never `assert` |

## Unsafe Shapes

1. **Swallowed around a check.** An auth, signature, permission or validation call in a
   `try` whose `catch` is empty or returns success. The check is skipped on any error.
   Rate as the bypass it causes. Pattern: `direct`.
2. **Empty handler.** Juliet bad (390, 391): the error is detected and nothing is done,
   so later code runs on bad state.
3. **Generic catch or throw.** Juliet bad (396, 397): `catch (Exception)` hides
   unexpected failures; `throw new Exception` forces callers to catch everything.
   Usually quality, `info` or `low`, unless it wraps a security step.
4. **Uncaught.** Juliet bad (248): an exception from input reaches the top of a thread
   or request and kills the process or the worker. DoS when remote input triggers it.
5. **Reachable assertion.** Juliet bad (617): `assert(data > 0)` where `data` comes from
   input. In debug builds it crashes the service; in release it vanishes and the check
   with it.

## Safe Shapes

- goodG2B: the same `try` wraps an operation that cannot raise for the given input.
- goodB2G: Juliet's good handlers catch the specific exception and log or recover; real
  code rejects the request and leaves the protected action unrun.

## False Positive Traps

- A broad catch at the very top of a request loop that logs and returns 500 is correct.
- Best-effort cleanup (`close` in `finally`) with an empty catch is fine.
- `assert` in tests, or on internal invariants input cannot reach, is not 617.
- `NDEBUG` only disables `assert` if it is defined before `<assert.h>` is included (or
  on the compiler command line). A `#define NDEBUG` after the include leaves every
  assert live. Check the order before calling an assert compiled out.
- Rust `unwrap()` on values proven present (a regex compiled from a literal) is fine.
