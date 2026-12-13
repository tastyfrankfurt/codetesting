# Dead Code: Pointer Quality

Part of `index.md`. CWE-467 `sizeof` on a pointer, 468 pointer scaling, 469 pointer
subtraction across buffers. Owned here; the memory-buffers family references this file
when a wrong size feeds a copy.

## Sinks

| Kind | What to report |
|------|----------------|
| `sizeof` pointer | `malloc(sizeof(p))`, `memset(p, 0, sizeof(p))`, `memcpy(d, s, sizeof(s))` on a pointer |
| scaling | `p + n * sizeof(T)` on a typed pointer (double scaling) |
| subtraction | `p2 - p1` where the pointers belong to different buffers |

## Sanitisers

| Kind | Required form |
|------|---------------|
| right operand | `sizeof(*p)`, `sizeof(T) * n`, or the array itself rather than a decayed pointer |

## Unsafe Shapes

1. **sizeof pointer.** Sizes 4 or 8 bytes instead of the buffer. If a copy uses it,
   report the copy under memory-buffers and this as the root cause.
2. **Double scaling.** Pointer arithmetic already scales by element size.

## Safe Shapes

- `sizeof` applied to an array in the same scope where it was declared.

## False Positive Traps

- `sizeof(p)` where the pointer size is really wanted (serialising a pointer, alignment
  math) is correct.
