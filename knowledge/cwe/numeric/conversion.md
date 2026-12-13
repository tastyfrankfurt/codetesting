# Numeric: Conversions

Part of `index.md`. CWE-194 sign extension, 195 signed to unsigned, 196 unsigned to
signed, 197 truncation, 681 wrong conversion between numeric types.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| cast | `(short)data`, `(char)data`, `(unsigned)data`, `(int)longValue`, `size_t n = intValue`, float to int |

## Sanitisers

| Kind | Required form |
|------|---------------|
| cast check | `if (data >= 0 && data <= TARGET_MAX)` before narrowing or changing sign |
| safe API | `Math.toIntExact`, `checked_cast`, `TryFrom` in Rust |

## Unsafe Shapes

1. **Narrowing cast.** `short s = (short)data` then `s` used as a length. Patterns: all.
2. **Negative to unsigned.** A signed value that can be negative becomes a huge
   `size_t`. Hand the sizing half to `size-arithmetic.md`.

## Safe Shapes

- goodG2B: the value before the cast is a small fixed number.
- goodB2G: both bounds checked against the target type before the cast.

## False Positive Traps

- A value parsed into `byte` or `short` from a fixed small set cannot overflow later
  additions of small constants. Compute the real range.
- Casts used only for display or hashing carry no security effect.
