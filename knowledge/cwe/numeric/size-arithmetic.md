# Numeric: Size Arithmetic

Part of `index.md`. CWE-680 integer overflow to buffer overflow and 839 range comparison
without a minimum. Owned here; the memory-buffers family references this file for any
size or index computed from a number.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `allocation` | `malloc(data * sizeof(int))`, `new int[data]`, `alloca(data)` |
| `array-index` | `buf[data]` after a signed check |

## Sanitisers

| Kind | Required form |
|------|---------------|
| overflow-checked size | `if (count > SIZE_MAX / sizeof(T))` before the multiply, or `calloc`, or `__builtin_mul_overflow` |
| two-sided check | `if (data >= 0 && data < count)` for indexes and sizes from signed values |

## Unsafe Shapes

1. **Negative passes a one-sided check.** `if (data < 100) malloc(data)` with signed
   `data` gives a huge `size_t`. Patterns: `cross-function`, `cross-file`.
2. **Overflowed size.** `count * sizeof(T)` overflows, small allocation, large write.
   Report CWE-680 or 190 and link to the memory-buffers finding for the write.

## Safe Shapes

- goodG2B: a small fixed count.
- goodB2G: the multiply is overflow-checked and the count is checked on both sides.

## False Positive Traps

- `calloc(n, size)` checks the multiply itself on modern libc.
- A size from a trusted constant table is goodG2B even if the arithmetic looks large.
