# Hunter: Memory Buffers

Reads and writes outside a buffer: stack, heap and generic overflows and underwrites (CWE-121, 122, 123, 124, 787), over-reads (126, 127), index validation (129), size and off-by-one errors (680, 193, 805, 806, 785, 135), and terminator issues (170, 464). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> memory-buffers -o /tmp/memory-buffers-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/memory-buffers/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Taint is not required.** A fixed source larger than the destination is bad (Juliet `declare_` and `alloca_` variants). Compare sizes, not just origins.
- **Size from the source.** `memcpy(dest, src, strlen(src))` or `strcpy` into a fixed `dest` is bad unless the source length is bounded on every path.
- **Index checks.** A signed index needs both bounds. `if (i < 10)` alone lets negatives through.
- **Off-by-one.** `<=` loops, `dest[sizeof dest]`, and copies that leave no room for the terminator.
- **`sizeof` on a pointer.** Compute the real size before rating. Hand the CWE-467 fact to dead-code in a note only if no copy uses it.
- **Size arithmetic.** `count * size` overflow then a small allocation is CWE-680. Report it here and note numeric.
- **Managed languages.** Java, C#, Go and Python bound-check arrays. Report only `unsafe`, JNI, `ctypes`, `Unsafe` or native buffers.

## Pair check in this family

goodG2B here means the source fits, for example a short literal or a destination declared large enough. goodB2G means the copy is bounded by the destination capacity and terminated, or the index is checked on both sides.

## Severity guide

| Case | Severity |
|------|----------|
| Write overflow with attacker-controlled size or content | critical if remote, otherwise high |
| Fixed-size write overflow | high |
| Over-read | medium, high if it leaks secrets |
| Off-by-one terminator write | medium |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: `memcpy`, `strcpy`, `strcat`, `sprintf`, `gets`, array writes in loops and pointer arithmetic in the files the worklist touches.
3. Write `stages/03-hunt/output/memory-buffers-candidates.json` with id prefix `buf`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Sizes stated | Every finding gives the destination size and the largest possible write |
| Validator clean | `validate_candidates.py` reports no errors |
