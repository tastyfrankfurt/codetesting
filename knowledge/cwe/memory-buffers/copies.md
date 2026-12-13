# Memory Buffers: Copies

Part of `index.md`. CWE-120, 121, 122, 123, 787 overflows, 785, 805, 806 wrong lengths.

## Sinks

| Sink kind | C/C++ examples |
|-----------|----------------|
| `memory-copy` | `memcpy`, `memmove`, `strcpy`, `strncpy`, `strcat`, `strncat`, `sprintf`, `snprintf`, `wcscpy`, `wcsncpy`, `gets`, `std::copy`, loop copies |
| path functions | `realpath`, `GetFullPathName`, `PathAppend` into a buffer smaller than `PATH_MAX` (785) |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `length-check` | `if (n < sizeof(dest))` or `n <= capacity - used` on every path before the copy, same variable |
| bounded API | `strncpy(dest, src, sizeof(dest) - 1); dest[sizeof(dest)-1] = '\0'`, `snprintf` with destination size |
| right-sized allocation | Destination allocated from the source length plus terminator, with overflow-checked size math |

A bounded API with the source length instead of the destination size is not a fix (805).

## Unsafe Shapes

1. **Copy sized by the source.** `memcpy(dest, src, strlen(src))` into a fixed `dest`.
   Patterns: `direct`, `cross-function`, `cross-file`, `via-container`.
2. **Destination too small for a fixed source.** `char dest[50]; memcpy(dest, src100, 100)`.
   Juliet's `char_declare_memcpy`. Patterns: all, often `via-opaque-type` and `via-global`.
3. **Size overflow then small allocation.** See `../numeric/size-arithmetic.md`; report
   the write here, the arithmetic there.

## Safe Shapes

- goodG2B: the source fits, for example the destination is declared large enough or the
  copied data is a short literal.
- goodB2G: the copy uses the destination capacity and terminates the string.
- C++ containers and `std::string` concatenation.

## False Positive Traps

- `strncpy` or `snprintf` sized with `sizeof(dest)` on an array (not a pointer) is bounded.
- A check in the caller can dominate the sink in the callee. Look up the call chain.
- Overflow inside an unreachable branch (constant-false guard) is dead code.
