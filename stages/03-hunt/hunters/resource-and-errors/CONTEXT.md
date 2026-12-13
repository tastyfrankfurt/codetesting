# Hunter: Resource and Errors

Resources and error paths handled badly: unchecked return values (CWE-252, 253), swallowed or over-broad exceptions (390, 391, 396, 397), exhaustion and uncontrolled allocation (400, 770 note, 789), leaks and missing release (404, 459, 772, 775), locks and threads (366, 364, 667, 764, 765, 833), loops and recursion (606, 674, 835) and reachable assertions (617). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

Knowledge gap: `knowledge/cwe/resource-and-errors/` is not written yet (taxonomy priority 2). Use the
interim table below and the shared sub-files listed in Inputs, and cap confidence at medium.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> resource-and-errors -o /tmp/resource-and-errors-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Kinds | `knowledge/juliet/source-sink-kinds.md` | Sink kinds, Sanitiser kinds | Vocabulary until the family folder exists |
| Shared sub-files | `knowledge/cwe/numeric/size-arithmetic.md` | Full file | Sizes from input |
| Shared sub-files | `knowledge/cwe/memory-lifetime/release.md` | Full file | Release pairing |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Interim knowledge

| Sink | Unsafe when | Real guard |
|------|-------------|------------|
| return value | Ignored result of `read`, `write`, `setuid`, `malloc`, `fgets`, file and lock calls | Result checked and the failure path handled |
| exception | Empty `catch`, `except: pass`, catching `Exception` or `Throwable` around security checks | Specific exception, logged, fail closed |
| allocation | Size, count or loop bound from input with no cap (`malloc(n)`, `new byte[n]`, `range(n)`) | Upper bound checked before use |
| release | File, socket, lock or connection not closed on error paths | `with`, `try-with-resources`, `defer`, RAII |
| `lock-or-thread` | Unlock missing on a path, double lock, lock order inversion, shared data without a lock | Scoped lock, consistent order |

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
