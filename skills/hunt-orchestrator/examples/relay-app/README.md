# Worked Run: relay-app

A Stage 03 run of the concurrency and auth-and-secrets hunters against the mapper's
third sample (`skills/dataflow-mapper/examples/relay-app/`, seven languages, deliberately
vulnerable, never build or run it). Triage was not run on this target.

The candidates were written by the same session that planted the cases, following each
hunter's CONTEXT.md and worklist. They prove the format, the knowledge plan and the pair
method across languages; they are not a blind recall test. A fresh-subagent run, as in
`rules/fan-out.md`, is the next step when a blind score is wanted.

## Reproduce

```
cp -r skills/dataflow-mapper/examples/relay-app targets/relay-app
cp skills/dataflow-mapper/examples/relay-app-dataflow.json stages/02-dataflow/output/
python3 skills/hunt-orchestrator/scripts/plan_hunters.py stages/02-dataflow/output/relay-app-dataflow.json \
    --target targets/relay-app -o stages/03-hunt/output/relay-app-hunt-plan.json
```

`python3 skills/hunt-orchestrator/scripts/test_relay.py` (also run by `test_hunt.py`)
re-seeds the app, then checks every planted line is seeded, both families are planned
and load their sub-files, both files validate, every planted CWE is found, every twin is
suppressed and no twin is reported.

## What the pair method did

| Lang | Planted case | Shape | Result |
|------|--------------|-------|--------|
| C | SIGHUP handler frees `g_buf` and calls `printf` | bad | conc-001 (364), conc-002 (479) |
| C | SIGTERM handler sets a `sig_atomic_t` flag | goodB2G | suppressed (snk-26) |
| C | Two threads `g_hits++` / locked twin | bad / goodB2G | conc-003 (366, low) / snk-24, snk-28 |
| Java | Double-checked locking without `volatile` / holder idiom | bad / goodB2G | conc-004 (609) / ep-2 |
| Java | `reaperThread.run()` / `start()` | bad / goodB2G | conc-005 (572) / snk-3 |
| Rust | `static mut TOTAL += n` in threads / `AtomicU64` | bad / goodB2G | conc-006 (366) / snk-9, snk-11 |
| Go | Quota check then `counts[user]++` on a package map / under `mu` | bad / goodB2G | conc-007 (362) / snk-15 |
| C# | `ReadJwtToken` then role check / `ValidateToken` | bad / goodB2G | auth-001 (347) / flow-2 |
| Go | `ParseUnverified` then role check / `jwt.Parse` with options | bad / goodB2G | auth-002 (347) / flow-6 |
| JS | `jwt.decode` / `jwt.verify` with `algorithms` | bad / goodB2G | auth-003 (347) / flow-8 |
| Rust | `dangerous_insecure_decode` / `decode` with `Validation` | bad / goodB2G | auth-004 (347) / snk-13 |
| Python | `X-User-Id` trusted from anyone / proxy allowlist first | bad / goodB2G | auth-005 (290) / src-4 |
| Python | Login without attempt limit / `FAILS` throttle | bad / goodB2G | auth-006 (307) / flow-4 |
| JS | `req.session.user` set without `regenerate` / regenerated | bad / goodB2G | auth-007 (384) / snk-20 |
| JS | `secret: "keyboard cat"` | bad | auth-008 (1391) |

Unplanted but real: conc-008, the throttle counter `FAILS` in the Python fixed twin is
itself updated without a lock, so a burst of parallel guesses counts as one. The auth
view still treats the throttle as the fix; the race is a separate, low finding. Notes
hand off unauthenticated `/charge` routes to access-control and the literal secret to
crypto-and-secrets.

## Mapper changes this run prompted

- `lock-or-thread` signatures for C/C++, Java, C#, Go, JS and Rust (Python had them),
  and token decode, verify and session-login lines as `credential-use` in all seven.
- `cwe-hints.json`: `credential-use` adds CWE-347 and 1391, `lock-or-thread` adds 364.
- The map sets per-node hints (572 on `run()`, 609 on the DCL, 384 on session logins),
  so each hunter's knowledge plan loads the right sub-file.
