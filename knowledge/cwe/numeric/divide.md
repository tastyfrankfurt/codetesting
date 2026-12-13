# Numeric: Divide by Zero

Part of `index.md`. CWE-369.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| division | `100 / data`, `100 % data`, floating division by a value from input |

## Sanitisers

| Kind | Required form |
|------|---------------|
| zero check | `if (data != 0)` before `/` or `%`. For floats compare `fabs(data) > 0.000001` |

## Unsafe Shapes

1. **Divide by input.** `100 / data` where `data` can be zero. Patterns: all.

## Safe Shapes

- goodG2B: a fixed non-zero divisor.
- goodB2G: a zero check on every path before the division.

## False Positive Traps

- Division where the divisor comes from a constant-true non-zero check in a helper is
  goodB2G. Resolve the helper before reporting.
- In languages that raise an exception the impact is a crash: rate it as availability.
