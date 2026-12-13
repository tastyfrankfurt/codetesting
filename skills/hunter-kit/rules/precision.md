# Rule: Precision

Every candidate costs a reviewer time. Scored benchmarks charge for it too: under the
CASTLE method (`evaluation/scoring.md`) a true positive earns 5, a silent clean unit 2,
and every other finding costs 1. Apply this rule at hunter-kit step 4 and before step 6.
It came from the CASTLE blind run (`evaluation/castle/score.md`).

## One finding per root cause

- Report the defect once, on the line of the faulty operation (the copy, the free, the
  dereference, the call with bad arguments), not on the declaration or the source.
- Do not file the consequences as extra findings. An overflow and the wrapped value
  stored later are one finding; put the consequence in `reasoning`.
- A defect another family owns goes in `notes` for that hunter, never as your finding.

## Name the root-cause CWE

Use the CWE that names the mechanism, at the level tools and scorers recognise. Put the
narrower id in `cwe_name` or `reasoning` when it adds detail.

| Situation | Report | Not |
|-----------|--------|-----|
| Unchecked allocation then dereference | 476 | 690 alone |
| Read past a buffer | 125 | 126 or 127 alone |
| Write past a buffer | 787, or 121 or 122 when the region is known | 120 alone |
| Cast between unrelated pointee types, then a read of unset bytes | 843 | 457 |
| Pointer built from an input integer | 822 | 476 or 843 |
| Swapped or wrong arguments to a first-party function | 628 (683 for order) | the downstream effect |
| Wrong comparison of a return value | 253 | 252 |

## Rate honestly

- `info` means not a vulnerability. A real weakness, even a small one, is at least
  `low`. CASTLE's integer overflow and wrong-return-check units were found but rated
  `info`, which hides them from anyone who filters on severity.
- `confidence: high` needs the full path read and every macro and helper on it expanded.

## Leave out

- Fixed, small allocations flagged as exhaustion or overflow. Compare the numbers.
- Unchecked results of `printf`, `puts`, `write` to a client, `close`, and
  `pthread_create` in demo code, unless the failure leads to a named wrong state.
- Look-alikes the pair check calls goodG2B or goodB2G. They go in `suppressed`.
- Style and quality issues outside your family's CWE list.

## Read what changes the meaning

Before a verdict, expand macros and read helpers on the path: `#define` of `false`,
`NULL` or `NDEBUG` (and its position relative to `<assert.h>`), wrappers that `exit` on
failure, macros that free, pointer swap helpers, `scanf` field widths. The C list is in
`knowledge/languages/c-cpp.md`, "Preprocessor and wrapper traps".

## Small targets

When the target is a set of small independent programs (each file has its own `main`),
treat each file as a unit: sweep the whole file for your family at step 5, not just the
lines the worklist names, because the map has little taint to route structural bugs
(loops, recursion, asserts, casts, argument order) to you.

## Audit

| Check | Pass Condition |
|-------|---------------|
| One per cause | No two of your findings share a fix |
| Base CWE | Each finding uses the root-cause CWE from the table where one applies |
| Severity floor | No real weakness is rated `info` |
