# Stage 03: Hunt

Choose which hunters to run from the data-flow map, then run each one as its own subagent.
Run up to {{MAX_PARALLEL_HUNTERS}} at once (4 while setup is unanswered).

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Previous stage | `../02-dataflow/output/<target-slug>-dataflow.json` | Whole file, read by the scripts | Decide which hunters are needed |
| Skill | `../../skills/hunt-orchestrator/SKILL.md` | Steps 1 to 3 | Plan, fan out, collect |
| Protocol | `../../shared/subagent-protocol.md` | Full file | How to brief and collect subagents |
| Hunters | `hunters/*/CONTEXT.md` | First line of each only | Know what each hunter covers |

## Hunters

Every hunter follows `skills/hunter-kit/SKILL.md` and adds its own checks.

| Hunter | Runs When | Knowledge |
|--------|-----------|-----------|
| `dead-code/`, `malicious-code/`, `external-calls/` | Always | `knowledge/cwe/<hunter>/` index and sub-files |
| `access-control/`, `auth-and-secrets/` | The map has a reachable entry point (`http-route`, `serverless`, `event`), or a hint maps to it | `knowledge/cwe/<family>/` index and sub-files |
| `sweep/` (one agent per chunk, `sweep-chunk-NN`) | Every full review, added by `skills/code-sweep/` after step 1 | None: reads code without the map, names the owning family |
| `injection/`, `path-and-files/`, `memory-buffers/`, `memory-lifetime/`, `numeric/`, `crypto-and-secrets/`, `web-output/`, `info-exposure/`, `resource-and-errors/`, `concurrency/`, `deserialization/` | A `cwe_hints` entry or sink kind maps to the family | `knowledge/cwe/<family>/` index and sub-files |

Families come from `knowledge/juliet/cwe-taxonomy.md`, followed as written while the
grouping awaits human review. A new family starts from `hunters/_cwe-family-template/`.

## Process

1. Run `plan_hunters.py` and list the hunters to run, with the reason for each. Then add
   the map-independent sweep with `skills/code-sweep/SKILL.md` steps 1 and 2. For a web
   target, rank its entry points with `skills/entry-ranker/SKILL.md` and note the top
   routes in the plan so `access-control` and `auth-and-secrets` read them first.
2. Brief each hunter per `subagent-protocol.md` and `skills/hunt-orchestrator/rules/fan-out.md`.
   Run them in parallel up to the limit, or in turn when the harness has no subagents.
3. Run `collect.py`: each `output/<hunter>-candidates.json` must exist, parse and validate.
   Re-run a failed hunter once, then flag it.
4. Keep the run summary `collect.py` writes: hunters run, counts, failures, cross-hunter notes.

## Checkpoints

| After Step | Agent Presents | Human Decides |
|------------|---------------|---------------|
| 1 | Hunter plan table with reasons and plan notes | Add, drop or reprioritise hunters |

## Audit

| Check | Pass Condition |
|-------|---------------|
| Plan followed | Every planned hunter has an output file, or is listed under Failures |
| Valid output | `collect.py` exits 0, or every failure is explained in the summary |
| Notes routed | Every cross-hunter note naming an unplanned hunter led to that hunter running |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Hunt plan | `output/<target-slug>-hunt-plan.json` | JSON from `plan_hunters.py` |
| Candidates | `output/<hunter>-candidates.json` | `skills/hunter-kit/rules/candidate-file.md` |
| Run summary | `output/<target-slug>-hunt-summary.md` | Markdown from `collect.py` |
| Entry ranking (web targets) | `output/<target-slug>-entry-ranking.json` and `.md` | `skills/entry-ranker/` |
