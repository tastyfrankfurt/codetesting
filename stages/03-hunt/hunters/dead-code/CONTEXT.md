# Hunter: Dead Code

Find code that can never run or whose results are never used, and judge whether it hides risk.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Data-flow map | `../../../02-dataflow/output/<target-slug>-dataflow.json` | `entry_points`, `unreached` | Starting list of unreached code |
| Format | `../../../../shared/finding-format.md` | Candidate finding, scales | Output shape |
| Target | `targets/<project>/` | Files named in `unreached` | Confirm each case |

## Process

1. For each `unreached` entry, confirm no caller exists (direct calls, function pointers, reflection, callbacks, exports).
2. Find branches guarded by constant conditions and code after unconditional returns.
3. Find feature flags and debug paths that are always off, and note if turning them on would expose risk.
4. Rate each case: plain dead code is `info`. Dead code with a dangerous sink or a hidden trigger goes higher and is noted for the malicious-code hunter.
5. Write candidates to `../../output/dead-code-candidates.json`.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Reachability checked | Every finding says which call mechanisms were ruled out |
| No false alarms on exports | Public library APIs are not reported as dead |
