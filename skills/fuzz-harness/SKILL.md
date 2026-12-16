---
name: fuzz-harness
description: Write fuzz harnesses for the top-ranked entry points (HTTP payloads aimed at the sink kinds the map shows, or Atheris, Jazzer and libFuzzer style harnesses), and with a human's go-ahead run them in a sandbox to confirm or refute static candidates.
---

# Fuzz Harness

## When to use

Stage 04, after triage has a first verdict for each group and `skills/entry-ranker/` has
ranked the entry points. Hypothesise, then prove: static findings are the hypotheses,
and a fuzz hit with a strong oracle is the witness that makes one `confirmed`.

Writing harnesses is static and always allowed. **Running** them runs the target, which
every other stage forbids. It is opt-in: only after the human approves at the Stage 04
checkpoint, only against the app under test, only inside the sandbox in `rules/sandbox.md`.

## Inputs

| Input | Where it comes from |
|-------|---------------------|
| Ranking | `stages/03-hunt/output/<slug>-entry-ranking.json` |
| Data-flow map | `stages/02-dataflow/output/<slug>-dataflow.json` |
| Findings or candidates | `stages/04-triage/output/<slug>-findings.json`, else `stages/03-hunt/output/*-candidates.json` |

## Steps

1. **Plan.** Run:
   `python3 skills/fuzz-harness/scripts/fuzz_plan.py stages/03-hunt/output/<slug>-entry-ranking.json --map stages/02-dataflow/output/<slug>-dataflow.json --candidates stages/04-triage/output/<slug>-findings.json --top 5 -o stages/04-triage/output/fuzz/<slug>-fuzz-plan.json`
   Each spec lists the route, its inputs, payload sets from the sink kinds, and the
   hypotheses (sinks and finding ids) it should prove or fail to prove.
2. **Complete each spec.** Load `rules/http-harness.md`. Work through every spec's `todo`:
   login, body encoding, base values, CSRF, missed inputs. Read the handler, not the plan.
3. **Code-level harnesses.** For specs with `code_level` set (parsers, regexes,
   deserialisers, memory sinks), load `rules/language-harness.md` and write one harness
   per function under `stages/04-triage/output/fuzz/harnesses/`.
4. **Checkpoint.** Present the plan: routes, payload sets, request budget, sandbox. Run
   nothing until the human says go. Without a go-ahead, stop here: the harnesses are the
   deliverable and the human can run them.
5. **Run in the sandbox.** Follow `rules/sandbox.md`, then:
   `python3 skills/fuzz-harness/scripts/http_fuzz.py stages/04-triage/output/fuzz/<slug>-fuzz-plan.json --base-url http://<sandbox-app>:<port> --allow-host <sandbox-app> -o stages/04-triage/output/fuzz/<slug>-fuzz-results.json`
6. **Verdicts.** Load `rules/verdicts.md`. Update findings: a `reproduced` hypothesis
   adds `fuzz_witness` and can raise status to `confirmed`; `not-reproduced` never
   rejects on its own. Each run also lists `discoveries`: anomalies no finding explains.
   Re-run `check_triage.py`.
7. **Discovery (optional, finds unknown bugs).** To hunt beyond the known findings, load
   `rules/discovery.md` and plan with `--discover` instead of `--top`. It fuzzes more
   routes in rank order, picks payloads by each input's type, and stops on the request
   and time budget. Review every `discovery` as a new candidate for Stage 03/04.

## Output

| Artifact | Location |
|----------|----------|
| Fuzz plan (completed specs) | `stages/04-triage/output/fuzz/<slug>-fuzz-plan.json` |
| Code-level harnesses | `stages/04-triage/output/fuzz/harnesses/` |
| Results (only after a run) | `stages/04-triage/output/fuzz/<slug>-fuzz-results.json` |

## Scripts

| Script | Does | Never does |
|--------|------|------------|
| `scripts/fuzz_plan.py` | Specs from ranking, map and findings; `--discover` for the open-ended hunt | Contact anything |
| `scripts/http_fuzz.py` | Sends the planned requests, applies oracles, records reproducers; honours request, time and quiet-route budgets | Follow redirects, use a proxy, pass a budget |
| `scripts/guard_lib.py` | Destination check (loopback or allowed private host, every resolved address), request and time budget, canary listener | Allow a public address |
| `scripts/oracles.py` | Strong and weak oracles, verdicts, form encoding | Call a weak signal proof |
| `scripts/report_lib.py` | Per-spec results, discoveries (unexplained anomalies), run summary | Judge a discovery for you |
| `scripts/payloads.json` | Non-destructive payload sets per sink kind | Delete, write or run anything but `echo` and `sleep` |
| `scripts/test_fuzz.py`, `test_fuzz_hang.py`, `test_discover.py` | Checks against their own 127.0.0.1 test apps | Touch a target |

## Pitfalls

- Pointing the runner at staging or production. The guard refuses public addresses;
  do not work around it with DNS or a tunnel.
- Reading silence as safety. A missed oracle often means a wrong encoding or a login
  that failed (`login_status` in the results). Fix the spec before concluding anything.
- Trusting results after a hang. If the summary says the app stopped answering, restart it
  and re-run the `not-run` specs with `--only` before concluding anything.
- Adding destructive payloads to "prove impact". A canary proves it.
