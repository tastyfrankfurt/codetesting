# Numeric

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Arithmetic that produces a wrong value: integer overflow (CWE-190), underflow (191),
unexpected sign extension (194), signed to unsigned conversion (195), unsigned to signed
(196), truncation to a smaller type (197), divide by zero (369), wrong numeric
conversion (681), range comparison without a minimum check (839), and overflow that
sizes a buffer (680). The harm usually lands in another family. Report the numeric CWE
where the wrong value is made, and note the downstream sink.

## Sources

Juliet's numeric cases use the widest source set in the suite, because a fixed value
can be dangerous here:
- Untrusted input parsed to a number: `network-read`, `console-read` (`fgets` then
  `atoi`, `fscanf("%d")`), `file-read`, `env-read`, `http-input`, `property-read`.
- `random`: `rand()`, `RAND32()`, `Random.nextInt()` give values across the whole range.
- `boundary-value`: `max` (`INT_MAX`, `LLONG_MAX`), `min`, `negative`, `zero`, `large`.
  These are bad sources here and good sources in injection.
The good source is a small fixed value such as `2`.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `overflow.md` | 190, 191 | arithmetic | Add, multiply, increment and decrement past the type range |
| `conversion.md` | 194, 195, 196, 197, 681 | arithmetic | Casts, sign changes, truncation |
| `divide.md` | 369 | arithmetic | Division and modulo by zero |
| `size-arithmetic.md` | 680, 839 | allocation, array-index | Wrong numbers that size or index memory. Shared with memory-buffers |

## Juliet Cases Studied

CWE190_Integer_Overflow and CWE191_Integer_Underflow (C: `char`, `short`, `int`,
`int64_t`, `unsigned_int` x `fgets`, `fscanf`, `rand`, `max`, `min`, `connect_socket` x
`add`, `multiply`, `square`, `preinc`, `postinc`, `predec`, `postdec`; Java: `byte`,
`short`, `int`, `long` x `connect_tcp`, `Property`, `random`), CWE194_Unexpected_Sign_
Extension, CWE195_Signed_to_Unsigned_Conversion_Error, CWE196_Unsigned_to_Signed_
Conversion_Error, CWE197_Numeric_Truncation_Error, CWE369_Divide_by_Zero (`int` and
`float`), CWE681_Incorrect_Conversion_Between_Numeric_Types, CWE680 (filed under the
buffer CWEs in Juliet).
