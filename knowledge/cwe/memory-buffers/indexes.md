# Memory Buffers: Indexes and Pointer Arithmetic

Part of `index.md`. CWE-124 underwrite, 126 over-read, 127 under-read, 129 index
validation, 193 off-by-one.

## Sinks

| Sink kind | C/C++ examples |
|-----------|----------------|
| `array-index` | `buf[i] = x`, `*(p + i)`, `buf[i]` reads, loop bounds, `p - n` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `range-check` | Index checked `>= 0` and `< count`. Upper bound alone is not enough for signed types |
| bounds-checked access | `.at()`, `std::span` with checks, Rust safe indexing |

## Unsafe Shapes

1. **Index from input with one-sided check.** `if (data < 10) buf[data] = 1;` with signed
   `data` allows negative indexes. Patterns: all control and data variants.
2. **Off-by-one.** `for (i = 0; i <= n; i++)`, `dest[sizeof(dest)] = 0`. Patterns: `direct`.
3. **Pointer arithmetic underwrite.** `data = buf - 8` then write. Patterns: `alias`,
   `via-opaque-type`.
4. **Over-read.** Reading `n` bytes from a buffer holding fewer, often a length taken
   from the message rather than the buffer.

## Safe Shapes

- goodG2B: a fixed in-range index.
- goodB2G: the index is range checked on both sides before the sink.

## False Positive Traps

- Loops bounded by a constant equal to the buffer size are safe if the type is unsigned
  or the start is zero.
- In Java and C# an out-of-range index throws. Report only if the exception crosses a
  trust boundary or skips a security step.
