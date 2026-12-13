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

## Why the misses happened, and what to change

1. **K13, sensitive data at rest (CWE-312).** No hunter owns "personal data written to the
   database in clear". The mapper records `users.update` as a query sink, but nothing tags
   fields like `ssn`, `dob`, `bankAcc` as sensitive, and crypto-and-secrets looks for keys
   and secrets, not PII. Fix: add a `sensitive-data` source kind (field-name list per
   language) to `knowledge/juliet/source-sink-kinds.md` and the seeder, and give
   crypto-and-secrets a "cleartext storage of sensitive data" check (CWE-312, CWE-359).
2. **K12, missing security headers (CWE-693).** Hunters judge flows, and an absent
   middleware is not a flow. Fix: a framework hardening checklist in
   `knowledge/languages/javascript.md` (helmet or equivalent, `x-powered-by`, nosniff,
   HSTS, CSP, cookie name), checked once per app by web-output from the entry point list.
3. **K21, middleware order.** Same cause as K12. Add "static and public routes before
   session and auth middleware" to that checklist.
4. **K08, cookie name.** Add the default `connect.sid` name to the same checklist (low).

## Other improvements the run showed

- **Taxonomy gaps.** `plan_hunters.py` warned that CWE-943, 95, 94, 73, 1104, 916, 208,
  538 and 116 are not in `knowledge/juliet/cwe-taxonomy.md`, and the injection validator
  warned on CWE-943. NoSQL injection and `eval` are core web CWEs; add them to the table.
- **Sink kind for regex.** The mapper invented `regex-test` because no kind fits a regex on
  input. Add it to `source-sink-kinds.md` with CWE-1333 so ReDoS planning is not a warning.
- **Report length.** The report writer produced a 1,298-line Markdown file and a
  3,101-line SARIF file, which break the 150-line rule. This run used
  `evaluation/tools/split_md.py` and `compact_json.py`; the report writer should page its
  output the same way.
- **Duplicate-family hunters.** auth-and-secrets and crypto-and-secrets both reported the
  session secret and seeded passwords; triage merged them. A shared ownership table would
  save hunter time.
- **Training-data caveat.** NodeGoat is famous. Comments, docs and branding were removed,
  but a model may still recognise the code. A second blind target the models cannot know
  would confirm these numbers.
