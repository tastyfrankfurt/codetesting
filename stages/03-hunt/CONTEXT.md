# Stage 03: Hunt

Choose which hunters to run from the data-flow map, then run each one as its own subagent.
Run up to {{MAX_PARALLEL_HUNTERS}} at once.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Previous stage | `../02-dataflow/output/<target-slug>-dataflow.json` | `cwe_hints`, `external_calls`, `unreached` | Decide which hunters are needed |
| Protocol | `../../shared/subagent-protocol.md` | Full file | How to brief and collect subagents |
| Hunters | `hunters/*/CONTEXT.md` | First line of each only | Know what each hunter covers |

## Hunters

| Hunter | Folder | Runs When |
|--------|--------|-----------|
| Dead code | `hunters/dead-code/` | Always |
| Malicious code | `hunters/malicious-code/` | Always |
| External calls | `hunters/external-calls/` | Always |
| CWE family hunters | `hunters/<family>/` | A `cwe_hints` entry maps to that family. Built from `hunters/_cwe-family-template/` once `knowledge/cwe/` exists |

## Process

1. Read the map and list the hunters to run, with the reason for each.
2. Brief each hunter per `subagent-protocol.md`. Run them in parallel up to the limit.
3. Collect each `output/<hunter>-candidates.json` and confirm it parses.
4. Write a one-page run summary: hunters run, candidate counts, failures, cross-hunter notes.

## Checkpoints

| After Step | Agent Presents | Human Decides |
|------------|---------------|---------------|
| 1 | Hunter list with reasons | Add, drop or reprioritise hunters |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Candidates | `output/<hunter>-candidates.json` | One file per hunter, candidate shape from `shared/finding-format.md` |
| Run summary | `output/<target-slug>-hunt-summary.md` | Markdown |
