# Stage 04: Triage

Merge, verify and rate every candidate finding. Report nothing below {{MIN_SEVERITY}}.
Run in a fresh context: triage is a second reader, not the hunter checking itself.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Previous stage | `../03-hunt/output/*-candidates.json` | Read by `dedupe.py` | Candidates to verify |
| Previous stage | `../03-hunt/output/<target-slug>-hunt-summary.md` | Cross-hunter notes | Leads hunters passed on |
| Rule | `../../skills/hunt-orchestrator/rules/dedupe-triage.md` | Full file | Merge, verify, status, feedback |
| Pairs | `../../skills/hunter-kit/rules/pair-verdict.md` | Full file | Re-run the good/bad check |
| Map | `../02-dataflow/output/<target-slug>-dataflow.json` | Flows cited by candidates | Check each path |
| Format | `../../shared/finding-format.md` | Verified finding, optional report fields, scales | Output shape |
| Knowledge | `../../knowledge/cwe/<family>/` index and the cited sub-file | False Positive Traps | Only when a verdict is unclear |
| Method | `../../knowledge/aixcc/candidate-validation.md` | Full file | Score-then-read order, key conditions, witness, root cause |

## Process

1. Run `skills/hunt-orchestrator/scripts/dedupe.py` on every candidates file to write the triage seed.
2. Score the groups, then for each in score order confirm the merge, re-read the cited
   code, re-run the pair check and write its key conditions.
3. Set `status`, then recheck severity and confidence against the scales and related groups.
4. Write a one-line fix for each confirmed or likely finding, and `verifier_notes` for all.
5. Keep rejected findings with a reason. List recurring false-positive patterns for `knowledge/`.
6. Run `check_triage.py` and fix every error. Save to `output/`.
7. Optional, web targets: write fuzz harnesses for the top-ranked routes with
   `skills/fuzz-harness/SKILL.md`. Running them is the one step that runs target code:
   only after the checkpoint below, only in its sandbox. Then apply its verdicts and redo step 6.

## Checkpoints

| After Step | Agent Presents | Human Decides |
|------------|---------------|---------------|
| 7, before any run | Fuzz plan: routes, payload sets, request budget, sandbox | Run it in the sandbox, or keep the harnesses unrun |

## Audit

| Check | Pass Condition |
|-------|---------------|
| Every candidate accounted for | `check_triage.py` passes: each candidate id is in exactly one `merged_from` |
| Evidence re-checked | Every confirmed finding's file and line were re-read in this stage |
| Suppressions reviewed | Hunters' `suppressed` lists were read and disagreements noted |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Triage seed | `output/<target-slug>-triage-seed.json` | JSON from `dedupe.py` |
| Verified findings | `output/<target-slug>-findings.json` | Verified shape from `shared/finding-format.md` |
| Triage notes | `output/<target-slug>-triage.md` | Markdown: merges, rejections, false-positive patterns |
| Fuzz plan, harnesses, results | `output/fuzz/` | `skills/fuzz-harness/SKILL.md` Output table |
