# Numeric: Overflow and Underflow

Part of `index.md`. CWE-190 and 191.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `arithmetic` | `data + 1`, `data * 2`, `data++`, `++data`, `data--`, `data * data`, `-data` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `range-check` before add | `if (data < TYPE_MAX)` before `data + 1`. `if (data > TYPE_MIN)` before `data - 1` |
| `range-check` before multiply | `if (abs(data) <= sqrt(TYPE_MAX))` for squares, `data < TYPE_MAX / 2` for `* 2`, with the negative side too |
| safe API | `Math.addExact` and friends (Java 8+), `__builtin_add_overflow`, checked arithmetic types |

## Unsafe Shapes

1. **Increment past max.** `data = INT_MAX or input; data++` (1.3 added prefix and
   postfix forms). Patterns: all control and data variants.
2. **Multiply or square input.** `result = data * data` with no bound. Patterns: all.

## Safe Shapes

- goodG2B: the same arithmetic on a small fixed value (`data = 2`).
- goodB2G: the same input with a range check that covers both bounds on every path, or
  a checked arithmetic API, with an error branch that does not use the result.
- Wider result type that truly cannot overflow, for example adding two `short` values
  into an `int` (verify the promotion happens before the operation).

## False Positive Traps

- Unsigned wrap is defined behaviour in C. It is still a flaw if the result sizes
  memory or controls a loop, but not if it is a hash or checksum.
- Java integers wrap silently. Overflow is a flaw only if the value is then used as a
  size, index, money amount or security decision.
- `random` sources are not attacker-chosen. Rate severity on what the wrong value can do.
