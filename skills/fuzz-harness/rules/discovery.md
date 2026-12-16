# Discovery: hunting unknown bugs

The default plan (`--top N`) confirms or refutes what static review already suspects.
Discovery (`--discover`) looks for bugs no finding predicted. Fuzzing is cheap to start
and expensive to finish, so discovery is bounded, not exhaustive: it spends a fixed budget
on the routes most likely to pay off.

## How it stays cheap

| Lever | Default | Effect |
|-------|---------|--------|
| Route order | ranking order | The most exposed, highest sink-reach routes are fuzzed first |
| `--max-routes` | 20 | Hard cap on routes, in rank order |
| Payloads per input | by name and sink | Each input gets only the classes that fit its guessed type plus the route's own sink kinds and a generic probe, not every class |
| `limits.quiet_cutoff` | 12 | A route with no signal after this many payloads is dropped, so budget flows to routes that react |
| `limits.max_requests` | 1500 | Whole-run request cap |
| `limits.time_budget_s` | 300 (`--time`) | Whole-run wall-clock cap; routes after it are left `not run`, never reported clean |

Raise any limit in the plan file or on the command line when a first pass is quiet and you
have budget to spend. Lower them for a quick look.

## Planning and running

```
python3 skills/fuzz-harness/scripts/fuzz_plan.py <ranking.json> --map <map.json> \
  --discover --max-routes 20 --time 300 --candidates <findings.json> -o out/<slug>-discover-plan.json
```

Complete the specs as in `rules/http-harness.md` (login, encoding, base values): an
unauthenticated session or a failing baseline makes discovery as blind as verification.
Keeping `--candidates` means known findings stay hypotheses, so their hits are not
re-reported as new. Then run `http_fuzz.py` in the sandbox (`rules/sandbox.md`), exactly
as for a verify run.

## Reading discoveries

The results file has a top-level `discoveries` list, strong first. Each is a hit that no
hypothesis explains:

```json
{"entry_id": "ep-9", "method": "GET", "path": "/report", "param": "format", "set": "file-path",
 "strength": "strong", "oracles": ["marker"], "payload": "../../../../etc/passwd",
 "request": {"method": "GET", "url": "...?format=../../../../etc/passwd"}}
```

- **strong** (marker, reflect, location, canary, header, timing): treat as a probable new
  bug. Open it as a Stage 03 candidate in the family the payload set names, cite this
  request as the witness, and run the normal triage.
- **weak** (error, status5xx, timing without a sink match): a lead, not a bug. A 500 or a
  stack trace means the input reached something fragile. Read the handler before filing it.

A discovery is a starting point, never a verdict. The same false-positive traps in each
family's `knowledge/cwe/<family>/` still apply: a reflected value that is HTML-escaped is
not XSS, an error that the app returns for any bad input is not injection.

## What discovery does not do

- It does not weaken any guard: still loopback or allowed private hosts only, no redirects,
  no proxy, non-destructive payloads.
- It does not fuzz every parameter combination or chain requests. Multi-step and
  second-order bugs still need a hand-written spec (`rules/http-harness.md`).
- It does not replace the hunters. It is a second net under them, best run once the map and
  findings exist so it can tell a known hit from a new one.
