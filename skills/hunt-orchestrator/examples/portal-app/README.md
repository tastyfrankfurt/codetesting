# Worked Run: portal-app

A Stage 03 run of the seven hunters added or upgraded in the second and third knowledge
passes, against the mapper's second sample (`skills/dataflow-mapper/examples/portal-app/`,
deliberately vulnerable, never run it). Each hunter ran as a fresh subagent with only the
four-line brief from `rules/fan-out.md`. Triage was not run on this target.

The first sample app stays unchanged so its golden run and triage keep their line numbers.

## Reproduce

```
cp -r skills/dataflow-mapper/examples/portal-app targets/portal-app
cp skills/dataflow-mapper/examples/portal-app-dataflow.json stages/02-dataflow/output/
python3 skills/hunt-orchestrator/scripts/plan_hunters.py stages/02-dataflow/output/portal-app-dataflow.json \
    --target targets/portal-app -o stages/03-hunt/output/portal-app-hunt-plan.json
```

`python3 skills/hunt-orchestrator/scripts/test_hunt.py` re-checks the saved files: every
file validates, every planted CWE is found and every safe twin is suppressed.

## What the pair method did

| Planted case | Juliet shape | Result |
|--------------|--------------|--------|
| `/search` echoes `q` into HTML | bad | web-001, CWE-79 |
| `/search/safe` with `markupsafe.escape` | goodB2G | suppressed by web-output (flow-2) |
| `/go` redirects to `next` | bad | web-002, CWE-601 |
| `/go/safe` parsed host allowlist | goodB2G | suppressed by web-output (flow-4) |
| Password written to the log | bad | inf-001, CWE-532 |
| `repr(exc)` returned by `/login` | bad | inf-002 (209), web-003 (81), auth-005 (204 enumeration) |
| `/orders/<id>` looked up by id only | bad | acc-002, CWE-566, though the SQL is parameterised |
| `/orders/safe/<id>` scoped to the session user | goodB2G | suppressed by access-control (flow-9) |
| `/admin/purge` without the decorators its sibling has | bad | acc-001, CWE-306 |
| `pickle.loads` of the request body | bad | des-001, CWE-502 |
| `json.loads` twin | goodB2G | noted by deserialization (no map node) |
| `bytearray(rows * 1024)` with no cap | bad | res-002, CWE-789 |
| `min(rows, 500)` twin | goodB2G | suppressed by resource-and-errors (flow-11) |
| Coupon check then mark, no lock, `threaded=True` | bad | conc-001, CWE-362 |
| Same steps inside `with LOCK:` | goodB2G | suppressed by concurrency (snk-14, src-9) |
| Webhook verify returns `True` on any exception | bad | res-001 (755) and auth-001 (347), related groups in dedupe |
| `app.secret_key = "dev"`, webhook key `b"k"` | bad | auth-002, auth-003, CWE-1391 |

Unplanted but real: web-004 (`/import/safe` returns a bare string, which Flask serves as
HTML), res-003 (no request body limit), res-004 (connections never closed), and the
session findings auth-006 to auth-009.

## Knowledge each hunter loaded

The worklist's plan loaded only matching sub-files, for example info-exposure took
`errors.md` and `logs.md` and skipped `memory.md` and `channels.md`; concurrency reached
`resource-and-errors/locks.md` through its index. access-control and auth-and-secrets had
empty worklists (structural families) and loaded their sub-files by fallback; both are
planned from reachable entry points (taxonomy rule 5).

## Mapper changes this run prompted

- `cwe-hints.json`: `http-response` adds CWE-209, `log-write` adds CWE-532 (so
  info-exposure gets error and log flows), `sql-query` adds CWE-639 (both access-control
  runs asked for IDOR hints on record lookups), `lock-or-thread` adds CWE-362.
- `python.json`: `allocation` and `lock-or-thread` sinks, and `.secret_key = "..."` as
  `credential-use`.
