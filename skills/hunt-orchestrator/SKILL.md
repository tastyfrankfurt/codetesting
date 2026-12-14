---
name: hunt-orchestrator
description: Plan which hunters to run from the data-flow map, fan them out as subagents (or in turn), collect and validate their output, then dedupe candidates into groups and check the triaged result.
---

# Hunt Orchestrator

## When to use

The lead agent uses it in Stage 03 (plan, fan out, collect) and Stage 04 (dedupe, triage
checks). Hunters never load it. Needs: read and write files, run `python3` (3.8 or later,
standard library), and ideally a way to start subagents. Works without subagents too.

## Inputs

| Input | Where it comes from |
|-------|---------------------|
| Data-flow map | `stages/02-dataflow/output/<slug>-dataflow.json` |
| Target root | `targets/<project>/` |
| Hunters | `stages/03-hunt/hunters/*/CONTEXT.md` |
| Brief and hunter rules | `shared/subagent-protocol.md` |

## Steps

1. **Plan.** Run:
   `python3 skills/hunt-orchestrator/scripts/plan_hunters.py stages/02-dataflow/output/<slug>-dataflow.json --target targets/<project> -o stages/03-hunt/output/<slug>-hunt-plan.json`
   Add the map-independent sweep with `skills/code-sweep/SKILL.md` steps 1 and 2.
   Present the table at the Stage 03 checkpoint. The human may add or drop hunters;
   edit the plan file to match.
2. **Fan out.** Load `rules/fan-out.md` and brief each planned hunter with its `brief`.
3. **Collect.** Run:
   `python3 skills/hunt-orchestrator/scripts/collect.py stages/03-hunt/output/<slug>-hunt-plan.json --map <map> --target targets/<project> -o stages/03-hunt/output/<slug>-hunt-summary.md`
   Re-run failed hunters once, as `rules/fan-out.md` says.
4. **Dedupe.** Run:
   `python3 skills/hunt-orchestrator/scripts/dedupe.py stages/03-hunt/output/*-candidates.json -o stages/04-triage/output/<slug>-triage-seed.json`
5. **Triage.** In a fresh context, load `rules/dedupe-triage.md` and turn each group into
   one verified finding (or more, if the rule says to split). Write
   `stages/04-triage/output/<slug>-findings.json` as `{"target": ..., "findings": [...]}`
   and the triage notes.
6. **Check.** Run `check_triage.py` as `rules/dedupe-triage.md` shows. Fix every error,
   then hand over to Stage 05.

## Knowledge to load

| File | Section | When |
|------|---------|------|
| `knowledge/juliet/cwe-taxonomy.md` | Choosing hunters from the map | Step 1, only if the plan needs a judgement call |
| `skills/hunter-kit/rules/pair-verdict.md` | Full file | Step 5 |
| `knowledge/cwe/<family>/index.md` and the cited sub-file | False Positive Traps | Step 5, only to settle a dispute |

## Output

| Artifact | Location |
|----------|----------|
| Hunt plan | `stages/03-hunt/output/<slug>-hunt-plan.json` |
| Run summary | `stages/03-hunt/output/<slug>-hunt-summary.md` |
| Triage seed | `stages/04-triage/output/<slug>-triage-seed.json` |
| Verified findings | `stages/04-triage/output/<slug>-findings.json`, read by `skills/report-writer/` |

A full worked run on the mapper's sample app is in `examples/README.md`.

## Scripts

| Script | Does | Never does |
|--------|------|------------|
| `scripts/plan_hunters.py` | Map hints to families via `knowledge/juliet/`, briefs per hunter | Decide a hint is a finding |
| `scripts/collect.py` | Existence, parse and validator checks, run summary | Edit hunter output |
| `scripts/dedupe.py` | Group duplicates by file, line and CWE; link overlapping groups | Drop or judge a candidate |
| `scripts/check_triage.py` | Stage 04 Audit table: coverage of every candidate id, status, fix, notes | Judge a verdict |
| `scripts/test_hunt.py` | Regression checks on the saved sample-app run and every index's Sub-files table | Need a target in `targets/` |

## Assumptions

- Harness-neutral. Claude Code, Codex CLI, Gemini CLI, GitHub Copilot and Cursor each get a
  `sast-hunter` subagent adapter (`setup/harnesses/README.md`); any other harness uses a
  general agent or single-agent mode. Setup is unanswered for the parallel limit (4) and
  the allowed-domain list (empty, so every destination is unlisted).
- The CWE grouping is followed as written, pending human review.
- Candidate ids are unique across hunters because each hunter has its own prefix.

## Pitfalls

- Pasting knowledge or target text into a brief. Paths only.
- Triage in the same context as hunting. The point of triage is a second reader.
- Merging by line alone. Two CWEs on one line are two findings, linked as related.
- Losing rejected findings. They feed `knowledge/` and must stay in the findings file.
