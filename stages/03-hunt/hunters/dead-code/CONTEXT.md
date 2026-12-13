# Hunter: Dead Code

Find code that can never run or whose results are never used, and judge whether it hides risk.
Covers CWE-561, 563, 570, 571, 398, 478, 480 to 484, 467 to 469, 489, and wrong arguments to a call (628, 683 to 688). Follows `skills/hunter-kit/SKILL.md`.
Paths are relative to the repository root.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Steps 1, 5, 6 and Scripts | Worklist, xref, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> dead-code -o /tmp/dead-code-worklist.json` | Read the whole output file | `unreached` nodes and entry points |
| Knowledge | `knowledge/cwe/dead-code/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | Live versus dead evidence |
| Reachability | `skills/dataflow-mapper/rules/reachability.md` | Unreached table | Call mechanisms to rule out |
| Format | `skills/hunter-kit/rules/candidate-file.md` | Full file | Output shape |
| Target | `targets/<project>/` | Files named in the worklist | Confirm each case |

## Process

1. Cut the worklist (hunter-kit step 1). Each `lone_nodes` entry is an `unreached` node.
2. For each unreferenced function, run `xref.py <target> <name>` and rule out every
   mechanism in the reachability table: aliases, strings and reflection, callbacks,
   implicit calls, exports. Name each mechanism you ruled out in `reasoning`.
3. For each unreachable branch, re-resolve the guard: find every write to the guard
   variable (`xref.py`) and confirm none can change it. A guard read from env, config or
   a build flag makes the branch live in another build: suppress as `live`, say which.
4. In the files the worklist touches, look for code after `return`, `throw` or `exit`,
   always-true checks that never reject, assignments in conditions and missing breaks.
   For each call to a first-party function, match each argument to the parameter's
   name and use in its definition (`logic-errors.md`, shape 5); swapped or wrong
   arguments are CWE-628 or 683, rated by their effect (low by default).
5. Rate each case:

| Case | Severity |
|------|----------|
| Dead code holding a dangerous sink (shell, eval, file delete, auth bypass) | low, plus a `malicious-code:` note |
| Always-true or always-false security check, so a guard does nothing | medium, the check's family in a note |
| Assignment in a condition or missing break that runs privileged code | medium |
| Plain dead or unused code | info |

6. Write `stages/03-hunt/output/dead-code-candidates.json` with id prefix `dead`. Live look-alikes
   go in `suppressed` with shape `live`. Run the validator.

## Rules

- No `Pair check:` line: the pair method does not apply. Use `confidence` instead:
  high when every mechanism is ruled out by reading, medium when xref was the main
  evidence, low when reflection or dynamic dispatch could still reach it.
- Use `end_line` for the last line of a dead function or branch, and `covers` for the
  `unreached` ids the finding accounts for.
- Use CWE-489 for a debug route or switch left in shipped code, CWE-561 otherwise.
- Generated and vendored code: one grouped finding, not one per function.
- Never report public library APIs, framework hooks or test entry points as dead.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every `unreached` id is cited by a finding or listed in `suppressed` |
| Reachability checked | Every finding names the call mechanisms it ruled out |
| No false alarms on exports | Public library APIs are not reported as dead |
| Hand-offs written | Every dead dangerous sink has a `malicious-code:` note |
| Validator clean | `validate_candidates.py` reports no errors |
