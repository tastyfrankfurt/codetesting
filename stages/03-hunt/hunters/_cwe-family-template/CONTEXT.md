# Hunter: [Family Name]

[One sentence: which weakness family this hunter covers, for example injection (CWE-78, CWE-89, CWE-90).]

<!-- Copy this folder to hunters/<family>/ once knowledge/cwe/<family>.md exists. -->

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Data-flow map | `../../../02-dataflow/output/<target-slug>-dataflow.json` | Flows whose source or sink has a `cwe_hints` entry in this family | The paths to check |
| Knowledge | `../../../../knowledge/cwe/[family].md` | Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps | What bad and good look like |
| Format | `../../../../shared/finding-format.md` | Candidate finding, scales | Output shape |
| Target | `targets/<project>/` | Files on the selected flows | Confirm each path |

## Process

1. Select the flows for this family from the map.
2. For each flow, read the code along the path and decide whether a sanitiser really neutralises the data.
3. Compare against the Unsafe and Safe Shapes. Check the False Positive Traps before reporting.
4. Look near the selected sinks for same-family sinks the map missed, and note them.
5. Write candidates to `../../output/[family]-candidates.json`.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Path traced | Every high-confidence finding cites a full flow |
| Safe variant ruled out | Every finding says why the code does not match a Safe Shape |
