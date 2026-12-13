_Part of retireeasy-report.md, section: Findings_

### [web-021] No framing protection on authenticated pages

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | likely |
| CWE | [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html) |
| Location | `server.js:68` |
| Hunter | web-output |

**Evidence:** middleware chain server.js:68-121 sets no X-Frame-Options or CSP frame-ancestors; helmet is declared in package.json but never required

**Data-flow path:**

   1. `server.js:68` (source): middleware setup with no security headers

**Why it matters:** No response sets X-Frame-Options or Content-Security-Policy frame-ancestors (no helmet, no setHeader calls in app/). Pages that change state (profile with SSN and bank details, contributions, benefits) can be framed for clickjacking. A reverse proxy outside the repository might add the header, which this review cannot see, hence medium confidence. Pair check: bad. G2B ruled out: pages are authenticated and state-changing (index.js:47-56). B2G ruled out: no framing header in server.js or app/routes, and helmet is not required.

**Fix:** Send X-Frame-Options: DENY or CSP frame-ancestors 'none' (helmet is already declared in package.json).

Merged from: web-021

### [auth-008] Sessions have no idle or absolute timeout

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | confirmed |
| CWE | [CWE-613](https://cwe.mitre.org/data/definitions/613.html) |
| Location | `server.js:78` |
| Hunter | auth-and-secrets |

**Evidence:** server.js:78-102 session({ secret: cookieSecret, saveUninitialized: true, resave: true }) with no cookie options; isLoggedInMiddleware at session.js:37 checks only req.session.userId.

**Data-flow path:**

   1. `server.js:78` (source): session({...}) with no cookie.maxAge, no store (MemoryStore), no rolling
   2. `app/routes/session.js:36` (sink): isLoggedInMiddleware trusts req.session.userId with no age check

**Why it matters:** With no cookie.maxAge, express-session's default MemoryStore never expires a session server-side, so a stolen or fixed session id (auth-001) stays valid until explicit logout or a process restart. No handler checks session age. Logout itself destroys the server session correctly (session.js:122). Assumption: express-session defaults as of the ^1.13 range in package.json:14. Pair check: bad. G2B ruled out: the session id is a client-held cookie that can be replayed. B2G ruled out: no maxAge, no store TTL and no age check anywhere between server.js:78 and session.js:37.

**Fix:** Set cookie.maxAge with rolling idle expiry and use a session store with TTL instead of the default MemoryStore.

Merged from: auth-008

### [cry-008] Hard-coded OWASP ZAP API key in config/env/development.js

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| Location | `config/env/development.js:6` |
| Hunter | crypto-and-secrets |

**Evidence:** zapApiKey: "v9dn..." (26-char literal) next to zapHostName 192.168.56.20 and zapPort 8080 at config/env/development.js:3-6.

**Data-flow path:**

   1. `config/env/development.js:6` (source): zapApiKey literal
   2. `config/config.js:10` (step): merged into exported config
   3. `config/config.js:13` (sink): whole config printed to stdout

**Why it matters:** An API key for a ZAP scanner on a private lab address, in dev or test environment config. No in-scope code reads zapApiKey, and the test directory that would use it is absent. The file still ships in the image and config/config.js:13 prints the whole config. Rated info because this is dev or test tooling config. Pair check: bad. G2B ruled out: literal at config/env/development.js:6 rather than an env var. B2G ruled out: no protected-source lookup.

**Fix:** Rotate the ZAP API key and load it from the environment in both development.js and test.js.

Merged from: cry-008, cry-009

### [res-003] Allocation update error after signup is passed to next() after the response is already sent

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | medium |
| Status | confirmed |
| CWE | [CWE-755](https://cwe.mitre.org/data/definitions/755.html) |
| Location | `app/routes/session.js:21` |
| Hunter | resource-and-errors |

**Evidence:** allocationsDAO.update(user._id, stocks, funds, bonds, (err) =&gt; { if (err) return next(err); }); called fire-and-forget at session.js:225, then res.render("dashboard") at session.js:239

**Why it matters:** handleSignup calls prepareUserData(user, next) at session.js:225 without waiting, then renders the dashboard at session.js:239. If allocationsDAO.update fails, next(err) at session.js:21 runs after (or racing) the response, so Express tries to send a second response (headers already sent) and the new account is left without allocation data. Assumption: the update can fail at runtime (database error). No attacker control over the failure and no check is skipped, so no security effect beyond inconsistent state: rated info. Pair check: bad. G2B ruled out: not a taint issue, structural error-path handling. B2G ruled out: the error is not awaited before the response is sent, session.js:225 and session.js:239.

**Fix:** No fix guidance recorded yet.

Merged from: res-003

## Suspected malicious code

No malicious-code findings.

## Dead code

### [dead-002] ResearchDAO.getBySymbol and its inner searchCriteria closure are never called and do nothing

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-561](https://cwe.mitre.org/data/definitions/561.html) |
| Location | `app/data/research-dao.js:13` |
| Hunter | dead-code |

**Evidence:** research-dao.js:13 this.getBySymbol = (symbol, callback) =&gt; { const searchCriteria = () =&gt; { if (symbol) { ... return { symbol }; } }; }; research.js:10 const researchDAO = new ResearchDAO(db);

**Data-flow path:**

   1. `app/routes/research.js:10` (source): const researchDAO = new ResearchDAO(db); researchDAO never referenced again (CWE-563)
   2. `app/data/research-dao.js:13` (step): this.getBySymbol defined, no caller
   3. `app/data/research-dao.js:15` (sink): const searchCriteria closure defined, never invoked; callback never called; db never used

**Why it matters:** xref getBySymbol: only the definition. xref researchDAO: only its declaration at research.js:10; displayResearch (research.js:12-34) fetches via needle and never touches the DAO. The searchCriteria hit at allocations-dao.js:86 is a different local closure in another file (allocations-dao.js:60), not this one. Inside getBySymbol the closure is never invoked, callback is never called and db is unused, so even if called the method has no effect. Ruled out: alias (only binding is the unused researchDAO), by string (no reflection, no string 'getBySymbol' anywhere), as a value (never passed as a callback), implicitly (not a constructor or hook), from outside (module exports ResearchDAO but its only importer is research.js; app-internal, not a published library). No dangerous sink inside. Plain dead code, info.

**Fix:** No fix guidance recorded yet.

Merged from: dead-002
