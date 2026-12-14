# Re-run: NodeGoat after the fixes, with the code sweep

Run on 2026-12-14 against the same blind copy (`prepare.sh`, byte-identical to run 1),
on main after PR 10 (NodeGoat fixes), 11 (AIxCC knowledge), 12 (CASTLE scoring and
precision rules) and 13 (map-independent code sweep). Fresh subagents for mapping, each of
the 12 family hunters, 2 sweep chunks, a routed memory-lifetime hunter, and triage.
During the run `evaluation/` and `research/output/` were moved out of the repository,
stage outputs from run 1 were cleared, and the four knowledge files that named NodeGoat
were reworded so they no longer point at its answers. Both runs are scored here with
`evaluation/tools/app_score.py` against `key.json` (the rows of `answer-key.md`).

**Caveat first.** The fixes were written after reading run 1's misses on this same target,
so this re-run measures whether the fixes work, not how the pipeline generalises.
`scoring.md` says never to count a re-run of the same units as a gain; read the numbers
below as a regression check. A new target is needed for a fair score.

## Scores (35 clean files, 21 vulnerable units, maximum 196, report-nothing floor 70)

| View | Run 1 | Run 2 |
|------|-------|-------|
| `strict`, security only (headline) | 129 (65.8%), P 41%, R 76% | 89 (45.4%), P 26%, R 67% |
| `castle`, security only | 141 (71.9%), P 46%, R 86% | 124 (63.3%), P 35%, R 90% |
| `strict`, all findings | 110 (56.1%) | 72 (36.7%) |
| `castle`, all findings | 122 (62.2%) | 107 (54.6%) |
| Key rows found, judged by hand | 18.5 of 21 | 20.5 of 21 |
| Wrong findings after triage | 2 | 0 (triage rejected both of run 1's, plus one more) |
| Findings reported | 52 | 67 |

Run 2 found more and was never wrong, yet scored lower. The CASTLE method charges -1 for
every finding that is not the first match on a key row, so the score fell because run 2
said the same thing more times, not because it said wrong things.

## What the fixes changed

| Key row | Run 1 | Run 2 | Fix that did it |
|---------|-------|-------|-----------------|
| K13 SSN and DOB stored in clear | missed | cry-004 (CWE-312) | `sensitive-field` source kind and `crypto-and-secrets/storage.md` |
| K12 security headers | half (framing only) | web-018 (no header middleware) and web-019 (`X-Powered-By`) | `web-output/hardening.md` H1, H2 |
| K21 static files after session | missed | web-020 (CWE-693) | `hardening.md` H3 |
| K08 default cookie name | not flagged | named in web-017 | `hardening.md` H4 |
| K09 autoescape off | one root finding at `server.js:137` | 10 per-template XSS findings, root named only in their evidence | none; a triage regression, now a rule (below) |
| Run 1's two false positives (NODE_ENV) | reported as needs-human | rejected by triage | PR 12 precision rules |
| Committed private key | reported (cry-007) | in triage notes only | none; now a crypto sweep step (below) |

## Why the score fell

| Cause | Effect | Fix applied in this PR |
|-------|--------|------------------------|
| Triage kept 10 XSS sinks as separate findings instead of one at the global autoescape setting, and so also lost the K09 match | Merging them by hand: castle 124 to 154, strict 89 to 119 | `dedupe-triage.md`: one global setting, one finding at the setting's line |
| Five CWE-1104 dependency rows (old express, mongodb driver, swig, node-esapi, EOL node image), mostly age alone with unverified advisories | Folding them: castle 124 to 131, strict 89 to 96 | `dependencies.md`: age alone goes into one `info` row per manifest |
| Real extras on files the key calls clean (seed passwords, config logged, ZAP key, lockout, email ReDoS, NoSQL operator injection) | Same in both runs | None. These are real and stay reported |

With both fixes simulated on run 2's own findings: castle 161 (82%), strict 126 (64%),
precision 50% and 38%. That is a simulation, not a run; the next blind run will tell.

Strict matching also missed K04, K07, K11, K13 and K16 for location, not detection: the
findings cite the insert call (`user-dao.js:45`), the regex test (`session.js:171`), the
DAO query (`allocations-dao.js:78`), the `update` call (`profile-dao.js:78`) and the session
setup (`server.js:78`) instead of the key line. Each is a defensible line on the same
path. A later scorer change could accept any line on the finding's `flow_path`; it is
not applied here, so both runs are scored the same way.

## What the code sweep caught

The chunker made two chunks: one 25-file chunk of 1,975 lines and one 1-line config file.
Sweep chunk 02 reported 6 findings without the map: user name enumeration (K05), weak
password policy (K07), no CSRF (K16), plain HTTP (K14), no security headers (K12) and no
login throttling. **All 6 duplicated a family finding and triage merged them; the sweep
found nothing the map-driven hunters missed.** Its value here was an independent second
reading that agreed with the family hunters on five key rows. On this small, well-mapped
app (87 flows, mapper coverage near complete) that cost one extra agent and about 84k
tokens for no new finding. The sweep should pay off where the map is thin: large targets,
dynamic dispatch, or languages the seeder knows less well.

## Scorer notes

- `app_score.py` is new: app-sized units (many key rows per file, every other in-scope
  file a clean unit), using `castle_score.py` for points and the Top-25 bonus.
- Its `--security-only` keeps external-calls rows that carry a CWE. `castle_score.py`
  drops every external-calls row, which would discard the SSRF (K20) and dependency
  findings in an app; there they are claims of a weakness, not inventory.
- A finding that matches two units goes to the one whose CWE it matches, then the one with
  no hit yet, then the nearest line.
