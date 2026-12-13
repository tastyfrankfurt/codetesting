# Hunter: Numeric

Arithmetic that goes wrong: integer overflow and underflow (CWE-190, 191), sign and width errors (194, 195, 196, 197, 681), divide by zero (369) and missing lower bound checks (839). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> numeric -o /tmp/numeric-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/numeric/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Boundary values are bad sources here.** `INT_MAX`, negative, zero and `random` values are the Juliet bad sources for this family, even though they are constants.
- **Both bounds.** A guard must cover the upper and lower bound for the exact operation (`data < INT_MAX / 2` and `data > INT_MIN / 2` before `data * 2`).
- **Width and sign.** Casts to a narrower or unsigned type before use as a size, index or loop bound.
- **Division.** Divisor from input or `random` with no zero check on every path.
- **Impact gate.** Overflow is only a security issue when the result sizes memory, indexes, loops, spends money or decides access. A wrapped hash or checksum is not a finding.
- **Size overflow.** `count * sizeof(T)` overflow feeding an allocation: report CWE-190 here and note memory-buffers.

## Pair check in this family

goodG2B is a small fixed value such as `2`. goodB2G is a two-sided range check or a checked arithmetic API, with an error branch that does not use the result.

## Severity guide

| Case | Severity |
|------|----------|
| Overflow that sizes an allocation or index from remote input | high |
| Overflow in money, quota or access decisions | medium to high |
| Divide by zero crash | low to medium |
| Wrap with no downstream use | info, or suppress |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: arithmetic on parsed input, casts, `malloc` size expressions and divisions in the files the worklist touches.
3. Write `stages/03-hunt/output/numeric-candidates.json` with id prefix `num`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Range shown | Every finding states the input range and the operation that leaves the type range |
| Validator clean | `validate_candidates.py` reports no errors |
