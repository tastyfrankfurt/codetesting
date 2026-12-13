# Triage notes: retireeasy

Second-reader triage of 78 seed groups (78 candidates from 12 hunters). The cited code was re-read for every group. Result: 53 verified findings in
`retireeasy-findings.json`: 40 confirmed, 9 likely, 3 needs-human, 1 rejected. `check_triage.py` passes with no warnings.

Severity of the 52 findings that were not rejected: 1 critical, 10 high, 9 medium, 18 low, 14 info.

## Checkpoint decisions (unattended run)

- `MIN_SEVERITY (unset)` is not set in setup, so nothing was filtered. Every severity, `info` included, goes to Stage 05.
- Merging went further than exact duplicates where the dedupe rule allows it: "same root cause at two sinks, one fix closes both, so merge".
  Every merged id stays in `merged_from`, and each merge is explained in `verifier_notes`.
- Where a better location existed, it was used and the change is noted: acc-003 moved to `app/routes/allocations.js:18`, and acc-001 moved to `app/routes/index.js:55`.

## Merges

| Kept id | Merged | Why |
|---------|--------|-----|
| web-019 (now CWE-79) | web-003, web-004, web-006 to web-017 | 14 template XSS sinks whose only missing guard is `swig.setDefaults({autoescape:false})` at server.js:137. One fix closes all of them. web-001, web-005 and web-018 stay separate because autoescape would not fix them |
| acc-001 (now CWE-862) | acc-002, dead-001 | Cross-hunter: GET and POST /benefits are missing the admin guard, and the guard itself (isAdminUserMiddleware) is the unwired "dead" middleware. One fix at index.js:55-56 |
| auth-004 (CWE-1391) | cry-002, cry-003, cry-004 | Cross-hunter: the same seeded accounts with fixed passwords in db-reset.js, deployed by postdeploy and compose. One fix in the seed script |
| cry-001 (CWE-798) | auth-002 | Cross-hunter: the same hard-coded session secret, at its definition (all.js:8) and at its use (server.js:82) |
| inj-009 (CWE-114) | pth-001 | Cross-hunter: the same line, where NODE_ENV builds the require() path. Injection owns the code-loading sink kind |
| inj-001 | inj-002, inj-003 | Three adjacent eval() calls in one handler, fixed by one change |
| cry-005 | cry-006 | Plaintext storage and plaintext compare. The hunter itself says one bcrypt change fixes both |
| cry-008 | cry-009 | The same ZAP API key literal in development.js and test.js |

Kept separate on purpose:
- Each inventory row and its risk finding: ext-001/ext-002, ext-006/ext-007/ext-008, ext-009/ext-010, ext-011/ext-012, ext-014/ext-015.
- Related pairs that have different CWEs and fixes: inj-004/acc-003, ext-002/web-001, web-020/cry-010, auth-008/web-020.

## Severity changes

| Id | From | To | Reason |
|----|------|----|--------|
| ext-002 SSRF | critical | high | Needs a (self-registered) session. It gives read access to internal HTTP services, not direct code execution, and the internal MongoDB is not reachable over HTTP |
| res-002 email ReDoS | medium | high | Unauthenticated. I timed the copied pattern in Python's backtracking engine, not the target: it grows cubically, and the 100 kB body limit allows input large enough to stall the event loop |
| acc-003 allocations IDOR | high | medium | The exposed data is allocation percentages and names |
| cry-001 session secret | high | medium | Sessions are stored server-side, so a forged signature only presents ids that already exist |
| inj-005 login operator injection | medium | low | The === password compare blocks any login bypass. What remains is a username oracle that adds little to auth-005 |
| auth-005 enumeration, auth-008 no timeout, inf-001 error text | medium | low | Minor impact on its own |
| web-005 javascript: href | medium | low | Reflected only on the failure branch, not stored. It needs a forged POST and a click |
| cry-007, inj-008, inj-009 | medium/low | low (needs-human) | The deciding fact is in deployment, not in the code |

## Rejections

- life-001 (CWE-476, profile.js:22): the null `doc` happens only when the session's own user record is missing. That needs an operator to drop the database while sessions are live, and no attacker can trigger it. It is a robustness bug (good1 shape for an attacker), not a weakness.

## Needs human

- inj-008 (Gruntfile.js:165): can anyone less trusted than the operator set NODE_ENV or the grunt task argument, for example a CI job fed by pull requests?
- inj-009 (config/config.js:8): the same question for the process environment (Heroku config vars, compose env).
- cry-007 (artifacts/cert/server.key): is this key or its certificate used by any TLS endpoint? It ships in the image.

## Suppressions reviewed

All 185 `suppressed` entries were read. I disagree with none, with one caveat:
- web-output snk-28/snk-46 and injection snk-70 (error.js:10, error-template.html:11) were suppressed as goodG2B for XSS, on the grounds that no traced error message carries request text. A MongoDB `$where` syntax error raised by a crafted `threshold` (inj-004) may echo part of the injected expression into `{{error}}` with autoescape off. The injection hunter left this open too. It is not raised as a separate finding, because the web-019 fix (restore autoescape) and the inf-001 fix (generic error page) both close it.

## False-positive patterns for knowledge/

- A null dereference on a DB lookup keyed by the session user id (memory-lifetime / resource-and-errors). The null branch is reachable only through operator action, which makes it a good1 shape for an attacker. Seen in life-001, and the same pattern was noted in other handlers.
- A require() or exec() path built from NODE_ENV or a build-task argument (injection / path-and-files). Two hunters reported it, in inj-008, inj-009 and pth-001. The source is the operator's environment. pair-verdict says not to treat an env value as a G2B constant, so these should default to needs-human/low, not confirmed.
- One global encoding switch (autoescape off) reported once per render site (web-output). The hunter reported 14 sinks and the root cause separately. These should be collapsed into the root-cause finding, with sinks listed, whenever one fix closes all of them.
