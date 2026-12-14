# Hunter: Memory Lifetime

Using memory outside its valid life: leaks (CWE-401, 772 note), double free (415), use after free (416), uninitialised use (457, 665, 824), NULL dereference (476, 690), bad frees and mismatched release (590, 761, 762), type confusion and bad casts (843, 704), untrusted pointers (822, 823), expired pointers (825) and returning stack addresses (562, 587, 588). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> memory-lifetime -o /tmp/memory-lifetime-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/memory-lifetime/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Not taint driven.** The source is a state change: a free, a scope end, an allocation that can fail, a declaration without a value. Most work items are lone nodes.
- **Free then use.** Track every alias of the freed pointer, across calls and containers, to any later read or write.
- **Free twice.** Look for a callee that frees and a caller that frees again, and for destructors plus explicit deletes.
- **Mismatch.** `new[]` then `delete`, `malloc` then `delete`, `new` then `free`, `free` on stack or static memory, `free` of an advanced pointer.
- **NULL.** `malloc`, `realloc`, `fopen`, `getenv` results used before a check on some path.
- **Uninitialised.** A variable set on one branch and read after the join.
- **Casts and made-up pointers.** A pointer cast to an unrelated pointee type, or a pointer built from an input integer, is 843 or 822 even when the symptom is an uninitialised read or a crash.
- **Swap helpers and freeing macros.** Trace which block each name holds after every `f(&a, &b)` and expand every macro before ruling on a free or a use.
- **Managed languages.** Report only raw escapes: `unsafe`, JNI, `ctypes`, `Marshal`, `get()` or `release()` on smart pointers.

## Pair check in this family

goodG2B: the pointer is valid on every path to the same sink. goodB2G: the sink side guards it (NULL check, pointer reset to NULL after free, `delete[]`). `free(NULL)` is a no-op.

## Severity guide

| Case | Severity |
|------|----------|
| Use after free or double free reachable from input | high, critical if remote |
| NULL dereference from an unchecked allocation | medium |
| Uninitialised read | medium |
| Leak in a long-running path | low, info if only at exit |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: `free`, `delete`, `realloc`, `close`, destructors, and the first use after each allocation in the files the worklist touches.
3. Write `stages/03-hunt/output/memory-lifetime-candidates.json` with id prefix `life`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Lifetime traced | Every finding cites the release or allocation line and the bad use line |
| Validator clean | `validate_candidates.py` reports no errors |
