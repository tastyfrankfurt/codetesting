# Verdicts: hypothesise, then prove

Static review proposes, fuzzing tests. A fuzz run can confirm a finding; it can almost
never clear one. Use this table when updating `stages/04-triage/output/<slug>-findings.json`.

| Runner verdict | Meaning | Finding update |
|----------------|---------|----------------|
| `reproduced` | A strong oracle fired for a payload of the hypothesis' own sink kind | Add `fuzz_witness`; status may rise to `confirmed`; confidence `high` |
| `signal` | Only weak oracles fired (5xx, error text, size change), or a strong one fired with no kind to match | Add `fuzz_witness` with `"strength": "weak"`; status unchanged; re-read the code |
| `not-reproduced` | Nothing fired | Note it in `verifier_notes`; status unchanged |

## Strong and weak oracles

Strong: `marker` (computed canary such as `102947` from `13*7919`), `reflect` (raw
`<fzx...>` tag in HTML), `location` (Location header to `fuzz.invalid`), `canary` (local
listener received the token), `header` (injected response header), `timing` (slower than
baseline by most of the planned sleep). Weak: `status5xx`, `error`, `diff`.

A strong oracle on the wrong kind (a `marker` for code-eval on a route hypothesised as
SQL) is a new lead: add a candidate for the triage group it fits and say how it was found.

## The witness

```json
"fuzz_witness": {"entry_id": "ep-12", "param": "preTax", "payload": "13*7919",
  "oracle": "marker", "strength": "strong", "evidence": "...102947...",
  "request": {"method": "POST", "url": "http://fz-app:4000/contributions", "body": "preTax=13*7919"}}
```

It replaces the written witness of `knowledge/aixcc/candidate-validation.md` for this
finding. Keep `trigger_conditions` too; they explain why the request works.

## Why silence proves little

- The spec may be wrong: login failed, wrong encoding, a missed CSRF token.
- The oracle may be blind: stored XSS shows on another page, blind SSRF has no callback.
- The payload set may not fit the dialect.

So `not-reproduced` never lowers status. It is still worth a line, because a route
fuzzed with a working login and no signal is weaker evidence for `likely` than one never
tested.
