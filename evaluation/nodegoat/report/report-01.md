# SAST report: retireeasy

## Summary

52 findings reported.

| Severity | Count |
|----------|-------|
| critical | 1 |
| high | 10 |
| medium | 9 |
| low | 18 |
| info | 14 |

Top risks:

1. **POST /contributions passes preTax, afterTax and roth straight to eval (server-side code execution)** (critical, `app/routes/contributions.js:32`)
2. **threshold query parameter interpolated into a MongoDB $where JavaScript expression** (high, `app/data/allocations-dao.js:78`)
3. **Passwords stored in plaintext at signup and verified by plaintext comparison at login** (high, `app/data/user-dao.js:25`)

Anyone can create an account through the open signup page, so every route that needs only a login is reachable by any remote visitor in practice. With an account, an attacker can run code on the server (inj-001). Other high findings: one setting turns off HTML escaping in every template, which opens reflected and stored cross-site scripting across 14 pages (web-019); any logged-in user can open and change the admin-only benefits pages (acc-001); and every deployment seeds an admin account whose password is in the source code (auth-004). Several findings were merged during triage where one fix closes them all. Each finding lists the ids it absorbed under "Merged from".

## Scope

Reviewed: all first-party code under `targets/retireeasy/`: server code (`server.js`, `config/`, `app/routes/`, `app/data/`), support scripts (`artifacts/db-reset.js`, `Gruntfile.js`), first-party browser JS (`app/assets/js/chart/chart-data-morris.js`), Swig templates (`app/views/*.html`), build and deploy files (`package.json`, `Dockerfile`, `docker-compose.yml`, `app.json`, `Procfile`, `nodemon.json`, `cypress.json`), and the committed key in `artifacts/cert/` (as a secret only).

Excluded: vendored or minified third-party code (`app/assets/vendor/**`), `package-lock.json` (one inventory note, ext-016, was read from it), binaries (favicon, images), `LICENSE`, and tool config files read for context only. `node_modules/` is not in the tree, so third-party library behaviour (for example marked 0.3.5) was not inspected. Static review only: nothing was run. Hunters not run: memory-buffers, numeric, concurrency, deserialization.

## Findings

### [inj-001] POST /contributions passes preTax, afterTax and roth straight to eval (server-side code execution)

| Field | Value |
|-------|-------|
| Severity | critical |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) |
| Location | `app/routes/contributions.js:32` |
| Hunter | injection |

**Evidence:** contributions.js:32-34 const preTax = eval(req.body.preTax); const afterTax = eval(req.body.afterTax); const roth = eval(req.body.roth);

**Data-flow path (flow-1):**

   1. `app/routes/index.js:52` (source): app.post('/contributions', isLoggedIn, handleContributionsUpdate)
   2. `app/routes/contributions.js:32` (sink): eval(req.body.preTax)

**Why it matters:** The POST /contributions body field preTax is handed to JavaScript eval as-is, so any posted string runs as server-side code in the Node process, e.g. require('child_process').execSync(...). The route sits behind isLoggedIn only (index.js:52), and POST /signup (index.js:38, session.js:189-243) lets anyone create an account and get a session, so in practice any remote visitor can reach it; rated critical on that basis. The isNaN and &lt; 0 checks at contributions.js:47 run on the eval result, after the code has already run, so they guard nothing. All three fields (preTax :32, afterTax :33, roth :34) share this root cause; one fix (Number()/parseFloat in place of eval) covers all three. Pair check: bad. G2B ruled out: the argument is req.body.preTax, attacker-set HTTP input (contributions.js:32). B2G ruled out: no allowlist or numeric parse before eval; the validation at contributions.js:47 runs after the sink.

**Fix:** Replace the three eval calls with parseInt(value, 10) (or Number) and keep the existing isNaN, range and total checks.

Merged from: inj-001, inj-002, inj-003

### [inj-004] threshold query parameter interpolated into a MongoDB $where JavaScript expression

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-943](https://cwe.mitre.org/data/definitions/943.html) |
| Location | `app/data/allocations-dao.js:78` |
| Hunter | injection |

**Evidence:** $where: `this.userId == ${parsedUserId} && this.stocks &gt; '${threshold}'`

**Data-flow path (flow-11):**

   1. `app/routes/allocations.js:21` (source): const { threshold } = req.query
   2. `app/routes/allocations.js:23` (step): getByUserIdAndThreshold(userId, threshold, ...)
   3. `app/data/allocations-dao.js:62` (step): if (threshold) branch
   4. `app/data/allocations-dao.js:78` (step): $where template literal with '${threshold}'
   5. `app/data/allocations-dao.js:86` (sink): allocationsCol.find(searchCriteria())

**Why it matters:** GET /allocations/:userId?threshold=... (index.js:63, isLoggedIn only, open signup) passes req.query.threshold unchanged into a template literal that becomes a MongoDB $where JavaScript expression, which the server evaluates for each document. A value such as 0'; return true; ' closes the string literal and makes the predicate always true, so the query returns every user's allocations, not just the caller's. A value like '; while(true){}; ' ties up the mongod JS engine (DoS). Mongo 4.4 (docker-compose.yml:14) still supports $where. CWE-943 is used because the interpreter is MongoDB server-side JavaScript, not SQL. It is the NoSQL counterpart of CWE-89 in the queries.md shape 'concatenate then execute'. Only userId is parseInt'd (allocations-dao.js:58); threshold is not. Pair check: bad. G2B ruled out: threshold comes from req.query (allocations.js:21). B2G ruled out: no type conversion, allowlist or parameterised query on threshold before allocations-dao.js:78; parseInt at :58 applies to userId only.

**Fix:** Remove $where: validate threshold as an integer 0-99 and query {userId: parsedUserId, stocks: {$gt: threshold}}.

Merged from: inj-004

### [cry-005] Passwords stored in plaintext at signup and verified by plaintext comparison at login

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-256](https://cwe.mitre.org/data/definitions/256.html) |
| Location | `app/data/user-dao.js:25` |
| Hunter | crypto-and-secrets |

**Evidence:** const user = { userName, firstName, lastName, benefitStartDate, password } then usersCol.insert(user); bcrypt-nodejs is required at user-dao.js:1 but never called.

**Data-flow path:**

   1. `app/routes/session.js:196` (source): password from req.body in handleSignup
   2. `app/routes/session.js:220` (step): userDAO.addUser(..., password, ...)
   3. `app/data/user-dao.js:25` (step): password placed as-is in user document
   4. `app/data/user-dao.js:45` (sink): usersCol.insert(user)

**Why it matters:** The signup password goes from req.body (session.js:196) through addUser (session.js:220) into the users collection unchanged (user-dao.js:25, :45). A database read, backup or NoSQL injection exposes every password directly. The map has snk-91 as a lone node; this flow from src at session.js:196 is missing from it. Pair check: bad. G2B ruled out: the value is the user's real password from req.body at session.js:196. B2G ruled out: no bcrypt or other slow salted hash on any path; bcrypt imported at user-dao.js:1 is unused.

**Fix:** Hash passwords with bcrypt (already a dependency, user-dao.js:1) in addUser and verify with bcrypt.compare in validateLogin; rehash existing records on next login or reset.

Merged from: cry-005, cry-006

### [acc-001] Admin-only /benefits pages (list all users, change any user's benefit date) are guarded only by login; isAdminUserMiddleware is never wired

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) |
| Location | `app/routes/index.js:55` |
| Hunter | access-control |

**Evidence:** index.js:55-56 app.get/app.post('/benefits', isLoggedIn, ...) with no isAdmin; isAdmin = sessionHandler.isAdminUserMiddleware (index.js:27) is never used. GET returns every non-admin user's id, names and benefit date (benefits-dao.js:16); POST updates benefitStartDate for any userId taken from req.body (benefits.js:30-35, benefits-dao.js:24-28).

**Data-flow path (flow-31):**

   1. `app/routes/index.js:56` (source): app.post('/benefits', isLoggedIn, ...) - isAdmin (index.js:27) not attached
   2. `app/routes/benefits.js:33` (step): const { userId, benefitStartDate } = req.body
   3. `app/routes/benefits.js:35` (step): benefitsDAO.updateBenefits(userId, benefitStartDate, ...)
   4. `app/data/benefits-dao.js:25` (step): _id: parseInt(userId) - type conversion only
   5. `app/data/benefits-dao.js:24` (sink): usersCol.update({_id}, {$set:{benefitStartDate}})
      Sanitisers on path: type-convert: _id: parseInt(userId)

**Why it matters:** The benefits page is the admin function (login redirects admins to /benefits at session.js:117; layout.html:48 shows the menu link only when user.isAdmin). The route is guarded only by isLoggedInMiddleware (session.js:36), which checks that a session exists, not the role. isAdminUserMiddleware (session.js:25) is assigned to isAdmin at index.js:27 but attached to no route. updateBenefits takes the target userId from the request body (benefits.js:33) and writes the record with no owner or role check, so any authenticated user can set the benefit start date of any user by posting another _id. Sibling comparison: every authenticated route has isLoggedIn; none has isAdmin, although /benefits is the only admin action. Hiding the menu link in layout.html is a UI-only guard. Every hop re-read. Pair check: bad. G2B ruled out: userId comes from req.body at app/routes/benefits.js:33, editable by the client (hidden field in benefits.html). B2G ruled out: only parseInt at app/data/benefits-dao.js:25 (type, not authorisation) and isLoggedIn at app/routes/index.js:56 dominate the update; no role or ownership check exists.

**Fix:** Attach the existing isAdmin (sessionHandler.isAdminUserMiddleware) to GET and POST /benefits at app/routes/index.js:55-56, after isLoggedIn.

Merged from: acc-001, acc-002, dead-001
