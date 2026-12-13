# Memory Buffers

## Scope

Reads and writes outside a buffer's bounds in C and C++: stack overflow (CWE-121), heap
overflow (122), write-what-where (123), buffer underwrite (124), over-read (126),
under-read (127), improper array index validation (129), off-by-one (193), signed to
size conversions that size buffers (680, 195 overlap), wrong length in path functions
(785), length miscomputed from source not destination (805, 806), missing null
terminator (170), and wide versus narrow length mix-ups (135). Memory-safe languages
reach this family only through native code, `unsafe` blocks or array index exceptions.

## Sources

Two kinds of taint matter:
- **Size or index taint**: an untrusted number (`network-read`, `console-read`,
  `file-read`, `env-read` parsed to int) or a `random` or `boundary-value` number used as
  a length, count or index.
- **Content taint**: an untrusted string whose length decides how much is copied.
Fixed but wrong sizes are also sources here. Juliet's `declare_` and `alloca_` variants
use a buffer that is simply too small for a fixed 100-byte source.

## Sinks

| Sink kind | C/C++ examples |
|-----------|----------------|
| `memory-copy` | `memcpy`, `memmove`, `strcpy`, `strncpy`, `strcat`, `strncat`, `sprintf`, `snprintf`, `wcscpy`, `wcsncpy`, `std::copy`, loop copies |
| `array-index` | `buf[i] = x`, `*(p + i)`, `buf[i]` reads, loop bounds |
| `allocation` | `malloc(n * sizeof(T))`, `new T[n]`, `alloca(n)` when `n` is wrong |
| string length | `strlen` on data with no terminator, `%s` reads past end |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `length-check` | `if (n < sizeof(dest))` or `n <= capacity - used` on every path before the copy, same variable |
| `range-check` | Index checked `>= 0` and `< count`. Upper bound alone is not enough for signed types |
| bounded API | `strncpy(dest, src, sizeof(dest) - 1); dest[sizeof(dest)-1] = '\0'`, `snprintf` with destination size |
| right-sized allocation | Destination allocated from the source length plus terminator, with overflow-checked size math |

A bounded API with the source length instead of the destination size is not a fix (805).

## Unsafe Shapes

1. **Copy sized by the source.** `memcpy(dest, src, strlen(src))` into a fixed `dest`.
   Patterns: `direct`, `cross-function`, `cross-file`, `via-container`.
2. **Destination too small for a fixed source.** `char dest[50]; memcpy(dest, src100, 100)`.
   Juliet's `char_declare_memcpy`. Patterns: all, often `via-opaque-type` (64) and
   `via-global`.
3. **Index from input with one-sided check.** `if (data < 10) buf[data] = 1;` with signed
   `data` allows negative indexes. Patterns: all control and data variants.
4. **Off-by-one.** `for (i = 0; i <= n; i++)`, `dest[sizeof(dest)] = 0`, missing room
   for the terminator. Patterns: `direct`.
5. **Pointer arithmetic underwrite.** `data = buf - 8` then write. Patterns: `alias`,
   `via-opaque-type`.
6. **Size overflow then small allocation.** `malloc(count * sizeof(T))` where `count` is
   tainted, then a loop writes `count` items. Overlaps `numeric.md`.
7. **Unterminated string.** `strncpy` without adding `\0`, then `strlen` or `%s`.

## Safe Shapes

- goodG2B: the source fits, for example the destination is declared large enough or
  the copied data is a short literal.
- goodB2G: the index or length is range checked on both sides before the sink, or the
  copy uses the destination capacity and terminates the string.
- C++ containers with `.at()` or a size check, `std::string` concatenation.

## False Positive Traps

- `strncpy` or `snprintf` sized with `sizeof(dest)` on an array (not a pointer) is bounded.
- `sizeof(ptr)` where a pointer was meant is a bug (CWE-467), but the copy may still be
  small. Compute the real size before rating.
- A check in the caller can dominate the sink in the callee. Look up the call chain.
- Loops bounded by a constant equal to the buffer size are safe if the type is unsigned
  or the start is zero.
- Overflow inside an unreachable branch (constant-false guard) is dead code.

## Juliet Cases Studied

CWE121_Stack_Based_Buffer_Overflow and CWE122_Heap_Based_Buffer_Overflow (`char_type_
overrun_memcpy`, `CWE805_char_declare_memcpy`, `CWE806_char_alloca_ncat`, `CWE131_
memcpy`, `CWE129_fgets`, `CWE193_char_ncpy`, `dest_char_alloca_cpy`), CWE123_Write_What_
Where_Condition, CWE124_Buffer_Underwrite, CWE126_Buffer_Overread, CWE127_Buffer_
Underread, CWE680_Integer_Overflow_to_Buffer_Overflow, CWE785_Path_Manipulation_Function_
Without_Max_Sized_Buffer. Java CWE129_Improper_Validation_of_Array_Index and
CWE193_Off_by_One_Error show the same index shapes ending in an exception.
