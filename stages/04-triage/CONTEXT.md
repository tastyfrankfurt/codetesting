# Stage 04: Triage

Merge, verify and rate every candidate finding. Report nothing below {{MIN_SEVERITY}}.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Previous stage | `../03-hunt/output/*-candidates.json` | Full files | Candidates to verify |
| Previous stage | `../03-hunt/output/<target-slug>-hunt-summary.md` | Cross-hunter notes | Leads hunters passed on |
| Map | `../02-dataflow/output/<target-slug>-dataflow.json` | Flows cited by candidates | Check each path |
| Format | `../../shared/finding-format.md` | Verified finding, scales | Output shape |
| Knowledge | `../../knowledge/cwe/<family>.md` | False Positive Traps | Only when a verdict is unclear |

## Process

1. Merge duplicates: same sink and same root cause become one finding, listing all sources.
2. For each finding, re-read the cited code and confirm the path and the missing or broken sanitiser.
3. Set `status`, then recheck severity and confidence against the scales.
4. Write a one-line fix for each confirmed or likely finding.
5. Keep rejected findings with a reason. List recurring false-positive patterns at the end for `knowledge/`.
6. Save to `output/`.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Every candidate accounted for | Each candidate id appears in a finding's `merged_from` or in the rejected list |
| Evidence re-checked | Every confirmed finding's file and line were re-read in this stage |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Verified findings | `output/<target-slug>-findings.json` | Verified shape from `shared/finding-format.md` |
| Triage notes | `output/<target-slug>-triage.md` | Markdown: merges, rejections, false-positive patterns |
