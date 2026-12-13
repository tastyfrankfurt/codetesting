# Worked Example: sample-app

A four-file Flask app, written to exercise the mapper. It is deliberately vulnerable.
Never run it, install its imports or deploy it. It lives here, not in `targets/`, because
`targets/` is never committed.

| File | Plants |
|------|--------|
| `sample-app/app.py` | Five routes: command, SQL, safe SQL, file download, a debug route behind `DEBUG = False` |
| `sample-app/shell.py` | Shell sink, path check, an unreferenced function holding `os.system` |
| `sample-app/db.py` | Concatenated query and parameterised query |
| `sample-app/telemetry.py` | Outbound POST to a constant URL, hard-coded key |

## Run it

From the repository root:

```
cd skills/dataflow-mapper/examples
python3 ../scripts/seed_map.py sample-app sample-app -o sample-app-seed.json
cp sample-app-seed.json /tmp/sample-app-working.json   # then edit per SKILL.md steps 3 to 5
python3 ../scripts/finalise_map.py /tmp/sample-app-working.json --target sample-app -o sample-app-dataflow.json
python3 ../scripts/validate_map.py sample-app-dataflow.json --target sample-app
```

## What the seed found, and what the model changed

`sample-app-seed.json` is the raw seed: 6 entry points, 7 sources, 7 sinks,
4 sanitisers, 1 external call, 1 unreached function, 1 URL literal, no flows.

To reach `sample-app-dataflow.json` the model, following the rules:

| Step | Change | Rule |
|------|--------|------|
| 3 | Dropped the two `fetchone` `db-read` sources: the table writer is out of scope | `candidates.md`, Sources |
| 4 | Traced 5 flows, each citing every call hop across files | `tracing.md`, Forward pass |
| 4 | Listed `int()` and the bound `?` on flow-3, and `resolve()` plus `is_relative_to` on flow-4, because each sits on the path, dominates the sink and suits its family | `tracing.md`, Sanitisers |
| 4 | Pointed flow-5 at `ext-1`, not `snk-7`, because it is about what leaves the host | `reachability.md`, External calls |
| 5 | Resolved `if DEBUG:` to false, so no flow from the debug route. Added the branch as `dead-2` | `tracing.md`, Guards |
| 5 | Kept `legacy_cleanup` as `dead-1` after ruling out every call mechanism | `reachability.md`, Unreached |
| 7 | `finalise_map.py` dropped the index, gave sources the hints of the sinks they reach, validated, and wrote `sample-app-dataflow.md` | `SKILL.md`, step 7 |

## What the hunters get

- Injection hunter: flow-1 (CWE-78) and flow-2 (CWE-89) with no sanitiser, and flow-3 as
  a sanitised comparison case.
- Path hunter: flow-4, already sanitised, so it should confirm and move on.
- External-calls hunter: ext-1 with flow-5 showing user data leaving the host to a
  constant destination.
- Crypto and secrets hunter: snk-6, a hard-coded key.
- Dead-code hunter: dead-1 (a shell sink in dead code) and dead-2 (a command sink behind a
  constant-false flag). Both are worth a note to the malicious-code hunter.

## Second sample: portal-app

`portal-app/` (four files) plants bad and good twins for web-output, info-exposure,
resource-and-errors, access-control, deserialization, concurrency and auth-and-secrets.
`portal-app-seed.json` is the raw seed and `portal-app-dataflow.json` the confirmed map
(11 flows); the map's notes record the structural cases no sink kind fits (the coupon
race, the webhook check, routes without decorators). The hunter run is in
`skills/hunt-orchestrator/examples/portal-app/`.

## Third sample: relay-app

`relay-app/` (seven files, one per language: C, Java, C#, Go, JS, Rust, Python) plants
bad and good twins for concurrency and auth-and-secrets: signal handler races and
non-reentrant calls, unlocked counters, double-checked locking, `run()` for `start()`, a
check-then-act on a shared Go map, JWTs decoded without verification, a spoofable
identity header, an unthrottled login, session fixation and a sample session secret.
`relay-app-dataflow.json` is the confirmed map (8 flows); its notes record the cases no
sink kind fits. The seed is not saved: `test_relay.py` re-seeds the app and checks every
planted line is marked. The hunter run is in `skills/hunt-orchestrator/examples/relay-app/`.
