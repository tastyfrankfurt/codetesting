# Hunter: Resource and Errors

Resources and error paths handled badly: unchecked return values (CWE-252, 253), swallowed, generic or uncaught exceptions (390, 391, 396, 397, 248, 755) and reachable assertions (617), exhaustion from input-sized allocations, loops, recursion and regexes (400, 770, 789, 606, 674, 834, 835, 1333), handles not released (404, 459, 772, 775), and lock pairing (667, 764, 765, 832, 833). Races on shared data belong to concurrency. Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> resource-and-errors -o /tmp/resource-and-errors-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/resource-and-errors/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like, per language |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Fail closed.** The worst case is a swallowed error around an auth, crypto or validation step that lets the request continue. Look there first.
- **Input-driven exhaustion.** Report allocation and loops sized by input with no cap; skip fixed sizes.
- **Error paths.** Read every early `return` and `catch` between acquire and release.
- **Not a duplicate.** NULL dereference and leaks of raw memory belong to memory-lifetime. Note them there.

## Pair check in this family

goodG2B: the size or count is fixed or capped upstream. goodB2G: the return value is checked, the exception is specific and fails closed, the resource is released on every path.

## Severity guide

| Case | Severity |
|------|----------|
| Swallowed error that skips an auth or validation step | high |
| Unbounded allocation or recursion from remote input | medium to high |
| Deadlock or leak on an error path | low to medium |
| Ignored return with no security effect | info |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: `catch` and `except` blocks, ignored return values of security calls, allocation sizes and lock pairs in the files the worklist touches.
3. Write `stages/03-hunt/output/resource-and-errors-candidates.json` with id prefix `res`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Effect stated | Every finding says what the failure lets an attacker do, or is rated info |
| Validator clean | `validate_candidates.py` reports no errors |
