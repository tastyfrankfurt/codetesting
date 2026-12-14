# Score: blind run on OWASP NodeGoat

Run on 2026-12-13 against the blind copy `targets/retireeasy` (see `answer-key.md`).
Intake and mapping ran in one fresh subagent, each of the 12 hunters in its own fresh
`sast-hunter` subagent, and triage plus report in another. None of them saw the key.

## Headline

| Measure | Result |
|---------|--------|
| Documented vulnerabilities found | **18.5 of 21 (88%)**: 18 full, 1 half, 2 missed |
| Reported findings | 52 (1 critical, 10 high, 9 medium, 18 low, 14 info), plus 1 rejected |
| Real issues outside the key | 19, all re-read by hand |
| False positives | 2 (both triaged as needs-human, low) |
| Precision on security findings | 39 of 41 (95%), leaving out 10 inventory rows and 1 run artifact |

## Key rows

| Key | Vulnerability | Result | Finding |
|-----|---------------|--------|---------|
| K01 | `eval` injection | Found | inj-001 (critical) |
| K02 | NoSQL `$where` injection | Found | inj-004 |
| K03 | Log injection | Found | inj-007 |
| K04 | Plaintext passwords | Found | cry-005 |
| K05 | User name enumeration | Found | auth-005 |
| K06 | Session fixation | Found | auth-001 (likely) |
| K07 | Weak password policy | Found | auth-007 |
| K08 | Session cookie settings | Found | web-020 (no Secure/SameSite), auth-008 (no timeout); default cookie name not flagged |
| K09 | Autoescape off | Found | web-019 (merges 14 XSS sinks) |
| K10 | XSS in `href` | Found | web-005 |
| K11 | Allocations IDOR | Found | acc-003 |
| K12 | Security headers off | **Half** | web-021 covers framing only; x-powered-by, nosniff, HSTS, CSP not raised |
| K13 | SSN and DOB stored unencrypted | **Missed** | none |
| K14 | Cleartext HTTP | Found | cry-010 |
| K15 | `/benefits` missing admin check | Found | acc-001 (dead-code and access-control both saw it) |
| K16 | No CSRF | Found | auth-003 |
| K17 | marked 0.3.5 | Found | web-018 (likely) |
| K18 | Open redirect | Found | web-002 |
| K19 | ReDoS | Found | res-001 |
| K20 | SSRF | Found | ext-002 |
| K21 | Static assets after session | **Missed** | none (minor, a TODO in a comment) |

## Findings outside the key

| Class | Count | Findings |
|-------|-------|----------|
| Real extra issues | 19 | web-001 (SSRF body reflected as HTML), res-002 (email regex ReDoS, unauthenticated), auth-004 (seeded admin/Admin_123), auth-006 (no login lockout), inj-005 and inj-006 (operator objects in login and signup `userName`), cry-001 (hard-coded session secret), cry-007 (committed private key), cry-008 (ZAP key), inf-001 (raw error rendered), inf-002 (config with secrets logged), inf-003 (seed passwords logged), res-003 (`next()` after response), dead-002 (unused DAO method), ext-005, ext-008, ext-010, ext-012, ext-015 (build and dev supply-chain risks) |
| External-call inventory | 10 | ext-001, 003, 004, 006, 007, 009, 011, 013, 014, 016 (info rows the external-calls hunter must list) |
| Run artifact | 1 | dead-003: tutorial routes render views that do not exist, because this test removed them |
| False positive | 2 | inj-008 (NODE_ENV into a Grunt shell command) and inj-009 (NODE_ENV picks the config file): only someone who already controls the environment can use them |

Triage also rejected life-001 (null dereference no attacker can trigger), which is correct.

## Why the misses happened

- **K13, sensitive data at rest (CWE-312).** No hunter owned "personal data written to the
  database in clear". The map had the `users.update` sink, but nothing marked `ssn`, `dob`
  or `bankAcc` as sensitive, and crypto-and-secrets looked only for keys and passwords.
- **K12, K21, K08 (cookie name).** Missing header middleware, middleware order and a
  default cookie name are absences. Hunters judge flows, and an absence is not a flow.
- **Planning noise.** `plan_hunters.py` routed CWE-943, 95, 94, 73, 1104, 916, 208, 538
  and 116 by guesswork because the taxonomy did not list them, and the mapper had to
  invent a `regex-test` kind for ReDoS. Hunters still found these, but by luck of sink kind.

## Fixes applied (2026-12-13)

| Problem | Change |
|---------|--------|
| K13 | New source kind `sensitive-field` (`knowledge/juliet/source-sink-kinds.md`), a language-neutral name list the seeder applies (`skills/dataflow-mapper/scripts/signatures/sensitive-fields.json`), and `knowledge/cwe/crypto-and-secrets/storage.md` (CWE-311, 312) with a crypto-and-secrets family check |
| K12, K21, K08 | `knowledge/cwe/web-output/hardening.md` (CWE-693): an eight-item checklist with per-framework rows for all seven languages, run once per web app by the web-output hunter |
| K17 found by luck | `knowledge/cwe/external-calls/dependencies.md` (CWE-1104): a manifest and lock-file sweep in the external-calls hunter |
| Taxonomy gaps | Fourth taxonomy pass placed every unplaced CWE; `families.UNPLACED` is now empty |
| No ReDoS kind | Sink kind `regex-test` with CWE-1333, seeder signatures and language rows in all seven languages |
| NoSQL invisible to the seeder | `sql-query` now covers NoSQL; MongoDB signatures in all seven languages, CWE-943 hint, NoSQL shapes in `knowledge/cwe/injection/queries.md` and the injection hunter |
| needle missed as an outbound call | JS `http-request` signature adds `needle`, `request`, `superagent`, `undici` |
| 1,298-line report | `skills/report-writer/scripts/page_output.py` pages Markdown at headings and SARIF one result per line, with a test |
| Auth and crypto both reporting secrets | auth-and-secrets now notes secret values to crypto-and-secrets instead of reporting them |

On the stripped copy the seeder now finds 22 `sensitive-field` sources (SSN and DOB writes
in `profile-dao.js` included), 6 `regex-test` sinks and 12 MongoDB query sinks, where it
found none of the three before.

## Still open

- **Training-data caveat.** NodeGoat is famous. Comments, docs and branding were removed,
  but a model may still recognise the code. A second blind target the models cannot know
  would confirm these numbers, and a re-run here would measure the fixes.
