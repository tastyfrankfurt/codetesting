# Worked Run: sample-app

A full Stage 03 and Stage 04 run on the data-flow mapper's sample app
(`skills/dataflow-mapper/examples/sample-app/`, deliberately vulnerable, never run it).
Every hunter ran as a fresh subagent that saw only its brief, as `rules/fan-out.md` says.
Triage ran in a separate fresh context.

## Reproduce

From the repository root (copy the app into `targets/`, which is never committed):

```
cp -r skills/dataflow-mapper/examples/sample-app targets/sample-app
cp skills/dataflow-mapper/examples/sample-app-dataflow.json stages/02-dataflow/output/
python3 skills/hunt-orchestrator/scripts/plan_hunters.py stages/02-dataflow/output/sample-app-dataflow.json \
    --target targets/sample-app -o stages/03-hunt/output/sample-app-hunt-plan.json
# brief each planned hunter (rules/fan-out.md), then:
python3 skills/hunt-orchestrator/scripts/collect.py stages/03-hunt/output/sample-app-hunt-plan.json \
    --map stages/02-dataflow/output/sample-app-dataflow.json --target targets/sample-app
python3 skills/hunt-orchestrator/scripts/dedupe.py stages/03-hunt/output/*-candidates.json \
    -o stages/04-triage/output/sample-app-triage-seed.json
```

`python3 skills/hunt-orchestrator/scripts/test_hunt.py` re-checks the saved files below.

## Files

| File | Stage | What it shows |
|------|-------|---------------|
| `sample-app/sample-app-hunt-plan.json` | 03 | 6 hunters chosen, 8 skipped, 4 unplaced CWEs noted |
| `sample-app/candidates/*.json` | 03 | Each hunter's candidates, suppressions and hand-off notes |
| `sample-app/sample-app-hunt-summary.md` | 03 | `collect.py` output: counts, notes, plan notes |
| `sample-app/sample-app-findings.json` | 04 | 10 candidates triaged: 5 confirmed, 1 likely, 2 needs-human, 2 rejected |
| `sample-app/sample-app-triage.md` | 04 | Merges, rejections, false-positive patterns |
| `sample-app/added/*.json` | 03 | access-control and auth-and-secrets, planned once taxonomy rule 5 existed. Not triaged |
| `portal-app/` | 03 | Second target for the second-pass and added families. See its README |
| `relay-app/` | 03 | Third target: concurrency and auth-and-secrets twins in seven languages. See its README |

## What the pair method did

| Planted case | Juliet shape | Result |
|--------------|--------------|--------|
| `/ping` host into `shell=True` | bad | inj-001, critical, confirmed |
| `/user` id concatenated into SQL | bad | inj-002, critical, confirmed |
| `/user/safe` `int()` plus bound `?` | goodB2G | suppressed by injection |
| `/download` `resolve()` plus `is_relative_to` | goodB2G | suppressed by path-and-files |
| `legacy_cleanup` shell sink, no caller | good1 | suppressed by injection, reported by dead-code |
| `/debug` behind `DEBUG = False` | good1 | dead-code finding; malicious-code view rejected in triage |
| telemetry POST of file name and key | not a pair case | inventory, third-party data and unlisted destination findings |
| HTTPS telemetry call, CWE-319 hint | goodB2G | suppressed by crypto-and-secrets |

No look-alike reached the report as a confirmed vulnerability. The two triage rejections
were malicious-code views with no intent signal; `rules/dedupe-triage.md` now says to
merge such views instead.

## Knowledge each hunter loaded

The worklist's knowledge plan named only the sub-files each hunter needed, for example
injection loaded `command-exec.md` and `queries.md` and skipped `code-eval.md`,
`format-and-splitting.md` and `reflection.md`; crypto-and-secrets loaded the shared
`external-calls/cleartext-and-tls.md` through its index instead of a copy.

The report-writer from the report-format PR turned `sample-app-findings.json` into
Markdown and SARIF, and its `validate_sarif.py` passed.
