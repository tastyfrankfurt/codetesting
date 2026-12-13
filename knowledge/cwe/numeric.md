# Numeric

## Scope

Arithmetic that produces a wrong value: integer overflow (CWE-190), underflow (191),
unexpected sign extension (194), signed to unsigned conversion (195), unsigned to signed
(196), truncation to a smaller type (197), divide by zero (369), wrong numeric
conversion (681) and range comparison without a minimum check (839). The harm usually
lands in another family: an overflowed size becomes a buffer overflow (680), a negative
index an out-of-bounds write. Report the numeric CWE where the wrong value is made, and
note the downstream sink.

## Sources

Juliet's numeric cases use the widest source set in the suite, because a fixed value
can be dangerous here:
- Untrusted input parsed to a number: `network-read`, `console-read` (`fgets` then
  `atoi`, `fscanf("%d")`), `file-read`, `env-read`, `http-input`, `property-read`.
- `random`: `rand()`, `RAND32()`, `Random.nextInt()` give values across the whole range.
- `boundary-value`: `max` (`INT_MAX`, `LLONG_MAX`), `min`, `negative`, `zero`, `large`.
  These are bad sources here and good sources in injection.
The good source is a small fixed value such as `2`.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `arithmetic` | `data + 1`, `data * 2`, `data++`, `++data`, `data--`, `data * data`, `-data` |
| division | `100 / data`, `100 % data`, floating division by a value from input |
| cast | `(short)data`, `(char)data`, `(unsigned)data`, `(int)longValue`, `size_t n = intValue` |
| `allocation` | `malloc(data * sizeof(int))`, `new int[data]` |
| `array-index` | `buf[data]` after a signed check |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `range-check` before add | `if (data < TYPE_MAX)` before `data + 1`. `if (data > TYPE_MIN)` before `data - 1` |
| `range-check` before multiply | `if (abs(data) <= sqrt(TYPE_MAX))` for squares, `data < TYPE_MAX / 2` for `* 2`, with the negative side too |
| zero check | `if (data != 0)` before `/` or `%`. For floats compare `fabs(data) > 0.000001` |
| cast check | `if (data >= 0 && data <= TARGET_MAX)` before narrowing or changing sign |
| safe API | `Math.addExact` and friends (Java 8+), `__builtin_add_overflow`, checked arithmetic types |

## Unsafe Shapes

1. **Increment past max.** `data = INT_MAX or input; data++` (1.3 added prefix and
   postfix forms). Patterns: all control and data variants.
2. **Multiply or square input.** `result = data * data` with no bound. Patterns: all.
3. **Negative passes a one-sided check.** `if (data < 100) malloc(data)` with signed
   `data` gives a huge `size_t`. Patterns: `cross-function`, `cross-file`.
4. **Narrowing cast.** `short s = (short)data` then `s` used as a length. Patterns: all.
5. **Divide by input.** `100 / data` where `data` can be zero. Patterns: all.
6. **Overflowed size.** `count * sizeof(T)` overflows, small allocation, large write.
   Report CWE-190 or 680 and link to `memory-buffers.md`.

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
- A value parsed into `byte` or `short` from a fixed small set cannot overflow later
  additions of small constants. Compute the real range.
- `random` sources are not attacker-chosen. Rate severity on what the wrong value can do.
- Division where the divisor comes from a constant-true non-zero check in a helper is
  goodB2G. Resolve the helper before reporting.

## Juliet Cases Studied

CWE190_Integer_Overflow and CWE191_Integer_Underflow (C: `char`, `short`, `int`,
`int64_t`, `unsigned_int` x `fgets`, `fscanf`, `rand`, `max`, `min`, `connect_socket` x
`add`, `multiply`, `square`, `preinc`, `postinc`, `predec`, `postdec`; Java: `byte`,
`short`, `int`, `long` x `connect_tcp`, `Property`, `random`), CWE194_Unexpected_Sign_
Extension, CWE195_Signed_to_Unsigned_Conversion_Error, CWE196_Unsigned_to_Signed_
Conversion_Error, CWE197_Numeric_Truncation_Error, CWE369_Divide_by_Zero (`int` and
`float`), CWE681_Incorrect_Conversion_Between_Numeric_Types.
