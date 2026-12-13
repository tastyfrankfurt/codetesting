# Dead Code: Logic Errors and No-effect Code

Part of `index.md`. CWE-563 unused value, 570 and 571 constant expressions, 398 quality
indicators, 478 missing default, 480 wrong operator, 481 assignment in a condition, 482
comparison as a statement, 483 block delimitation, 484 omitted break, 628 function call
with incorrectly specified arguments (683 wrong order, 685 wrong number, 686 wrong type,
687 wrong value, 688 wrong variable).

## Sinks

| Kind | What to report |
|------|----------------|
| check that cannot fail | Validation whose condition is always true, so it never rejects |
| no-effect statement | Result discarded, value assigned and never read, `x == 1;` as a statement |
| control slip | `if (a = b)`, missing braces, missing `break` or `default` |
| call mismatch | Arguments that do not fit the callee's parameters by meaning, order or unit |

## Sanitisers

Not applicable. Evidence of intent: a comment or test showing the fall-through or
constant is deliberate, compiler attributes such as `[[fallthrough]]`.

## Unsafe Shapes

1. **Always-true check.** `if (len >= 0)` on an unsigned type, `if (p != NULL)` after a
   deref. The check gives no protection. Overlaps the family whose sanitiser it fakes.
2. **Assignment in a condition.** `if (isAdmin = true)` makes the branch always run
   (CWE-481). Patterns: `direct`.
3. **Missing break or default.** Fall-through that runs privileged code for a second case.
4. **Misleading blocks.** Indentation suggests a statement is guarded when it is not (483).
5. **Swapped or wrong arguments (CASTLE 628).** `write_to_file(text, filename)` against
   `write_to_file(const char *filename, const char *text)`; `gte(b, a)` where the caller
   prints "a is smaller"; a decode called as `url_decode(src, dst)`; a hash or modulus
   helper given the length of the wrong buffer. Method: for each call to a
   first-party function, read its definition (`xref.py`) and match every argument to
   the parameter's name and use. Report on the call line; hand the effect (overflow,
   wrong file written, wrong check) to its family in a note.

## Safe Shapes

- Deliberate fall-through marked as such; `default:` branches that fail closed.

## False Positive Traps

- Constant conditions from configuration macros are live in other builds.
- Unused variables in generated code or test fixtures are noise. Group them.
