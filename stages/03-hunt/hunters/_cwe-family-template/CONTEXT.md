# Hunter: [Family Name]

[One sentence: which weakness family this hunter covers, with its CWEs.] Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.
Paths are relative to the repository root.

<!-- Copy this folder to hunters/<family>/ when a family is added to knowledge/juliet/cwe-taxonomy.md.
     Without knowledge/cwe/<family>/ yet, add an "Interim knowledge" table and Shared sub-files
     rows, and cap confidence at medium until research writes the folder. Add the id prefix to skills/hunter-kit/rules/candidate-file.md. -->

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> [family] -o /tmp/[family]-worklist.json` | Read the whole output file | Flows and lone nodes for this family |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/[family]/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- [Each check a hunter of this family must make that the knowledge file does not already force.]

## Pair check in this family

[What goodG2B and goodB2G mean here, especially where the family inverts them.]

## Severity guide

| Case | Severity |
|------|----------|
| [case] | [level] |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: [sink names] in the files the worklist touches.
3. Write `stages/03-hunt/output/[family]-candidates.json` with id prefix `[prefix]`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Validator clean | `validate_candidates.py` reports no errors |
