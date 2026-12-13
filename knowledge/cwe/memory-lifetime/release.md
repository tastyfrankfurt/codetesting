# Memory Lifetime: Release Errors

Part of `index.md`. CWE-416 use after free, 415 double free, 590 free of non-heap
memory, 761 free not at start, 762 mismatched release, 401 leak.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `deref` after release | `*p`, `p->field`, `p[i]` after `free(p)` or `delete p`, through any alias |
| `free-or-release` | second `free(p)`, `delete` on `new[]` memory, `free` on stack, global or `alloca` memory, `free(p + n)` |
| leak point | last reference to heap memory goes out of scope, is overwritten, or the function returns without release |

## Sanitisers

| Kind | Required form |
|------|---------------|
| reset after free | `free(p); p = NULL;` and no aliases kept |
| matching release | `malloc` with `free`, `new` with `delete`, `new[]` with `delete[]`, `fopen` with `fclose` |
| ownership | One owner releases. RAII, `std::unique_ptr`, try-with-resources, `using`, `defer` |

## Unsafe Shapes

1. **Free then use.** `free(data); printLine(data);` or an alias freed in another
   function. Patterns: `direct`, `alias`, `cross-function`, `cross-file`, `via-container`.
2. **Free twice.** Same pointer freed on two paths, or once in a callee and again in the
   caller. Patterns: `cross-function`, `cross-file`, `implicit-call` (destructor and
   explicit delete, or a copy without a copy constructor).
3. **Mismatched release.** `new[]` then `delete`, `malloc` then `delete`, `new` then
   `free`. Patterns: `via-container`, `cross-file`.
4. **Free of non-heap memory.** `free` on a stack array, `alloca` result or static.
5. **Free in the middle.** Pointer advanced by a loop (`data++`) then freed.
6. **Leak.** Allocation in a loop or error path without release, or pointer overwritten.

## Safe Shapes

- goodG2B: the pointer is valid on every path when it reaches the same sink.
- goodB2G: the sink side skips the second free, uses `delete[]`, or does not use the
  pointer after release. Class-based good cases add a deep-copying copy constructor.

## False Positive Traps

- `free(NULL)` is a no-op. Double free on a pointer reset to NULL is safe.
- Ownership transfer: a callee that frees a pointer it was given on purpose is fine if
  the caller never touches it again.
- Leaks in `main` right before exit are `info` at most.
