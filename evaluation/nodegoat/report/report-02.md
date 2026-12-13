_Part of retireeasy-report.md, section: Findings_

### [res-001] Exponential-backtracking regex /([0-9]+)+\#/ applied to bankRouting from the profile form

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) |
| Location | `app/routes/profile.js:61` |
| Hunter | resource-and-errors |

**Evidence:** const regexPattern = /([0-9]+)+\#/; const testComplyWithRequirements = regexPattern.test(bankRouting);

**Data-flow path (flow-25):**

   1. `app/routes/profile.js:50` (source): bankRouting destructured from req.body (POST /profile)
   2. `app/routes/profile.js:59` (step): regexPattern = /([0-9]+)+\#/ (nested quantifier, unanchored)
   3. `app/routes/profile.js:61` (sink): regexPattern.test(bankRouting)

**Why it matters:** POST /profile (app/routes/index.js:48) is behind isLoggedIn only, and accounts are self-registered through the open POST /signup (index.js:38), so any remote user can reach it. bankRouting comes straight from req.body at profile.js:50 with no type or length check and is tested at profile.js:61 by /([0-9]+)+\#/. The nested quantifier ([0-9]+)+ over the same character class, with the required '#' missing, makes V8's backtracking engine try every partition of a digit run: a string of about 30 to 40 digits with no '#' takes seconds to minutes, and the default body-parser limit (100kb, server.js:71-73, no limit set) allows far longer input. Node runs requests on one thread, so a single request stalls the whole server for all users. Every hop re-read. Pair check: bad. G2B ruled out: bankRouting is attacker-set request body data, profile.js:50. B2G ruled out: no length cap, no anchoring, no timeout or linear-time engine before the test at profile.js:61; the regex itself is the only check.

**Fix:** Replace the pattern with an anchored, non-nested one such as /^[0-9]{9}#?$/ and cap bankRouting length before testing.

Merged from: res-001

### [web-001] Research endpoint writes an attacker-chosen upstream response body raw into an HTML response

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) |
| Location | `app/routes/research.js:25` |
| Hunter | web-output |

**Evidence:** const url = req.query.url + req.query.symbol; needle.get(url, (error, newResponse, body) =&gt; { res.writeHead(200, {"Content-Type": "text/html"}) ... res.write(body); })

**Data-flow path (flow-9):**

   1. `app/routes/research.js:15` (source): req.query.url + req.query.symbol builds the fetch URL (flow-10 source)
   2. `app/routes/research.js:16` (step): needle.get callback receives the upstream body (flow-9 source)
   3. `app/routes/research.js:19` (step): Content-Type text/html on status 200
   4. `app/routes/research.js:25` (sink): res.write(body) with no encoding

**Why it matters:** GET /research (isLoggedIn, index.js:76) takes both the host and the path of the fetched URL from the query string (research.js:15). Whatever the upstream server returns is written unencoded into the response body at research.js:25 with Content-Type text/html on 200 (research.js:18-20); on non-200 no content type is set and browsers sniff the leading HTML. An attacker sends a logged-in victim /research?url=https://attacker.example/&symbol=x and the attacker's page runs script on the application origin (HTML body context). The session cookie is HttpOnly by express-session default, but the script can act as the user and read SSN and bank fields from /profile. A second source, the network-read body (flow-9), reaches the same sink; this finding covers both. Reflected on an authenticated page. Pair check: bad. G2B ruled out: url and symbol are req.query values (research.js:15), and the body comes from a server the attacker picks (research.js:16). B2G ruled out: res.write(body) at research.js:25 has no encoding, sanitiser or content-type restriction; text/html is set explicitly at research.js:19.

**Fix:** Do not write the upstream body into the app's origin as HTML: extract the needed fields and render them through an escaped template, or return it as text/plain with X-Content-Type-Options: nosniff.

Merged from: web-001

### [res-002] Polynomial-backtracking email regex on unauthenticated signup input

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html) |
| Location | `app/routes/session.js:181` |
| Hunter | resource-and-errors |

**Evidence:** const EMAIL_RE = /^[\S]+@[\S]+\.[\S]+$/; ... if (email !== "") { if (!EMAIL_RE.test(email)) {

**Data-flow path (flow-22):**

   1. `app/routes/session.js:198` (source): email destructured from req.body (POST /signup, no login)
   2. `app/routes/session.js:206` (step): validateSignup(userName, firstName, lastName, password, verify, email, errors)
   3. `app/routes/session.js:143` (step): EMAIL_RE = /^[\S]+@[\S]+\.[\S]+$/
   4. `app/routes/session.js:181` (sink): EMAIL_RE.test(email)

**Why it matters:** POST /signup (app/routes/index.js:38) needs no login. email comes from req.body at session.js:198 and reaches EMAIL_RE.test at session.js:181 with no length cap; the earlier checks (session.js:159-179) only constrain the other fields, which the attacker sets to valid values. \S also matches '@' and '.', so the three adjacent \S+ groups overlap: an input such as '@.' repeated many times followed by a whitespace character forces V8 to try every '@' split, every '.' split and every end position before $ fails, roughly cubic in input length. The default body-parser limit (100kb, server.js:71-73) allows tens of thousands of characters, enough to block the single Node event loop for a long time per request, denying service to all users. Polynomial rather than exponential, so rated medium. Every hop re-read. Pair check: bad. G2B ruled out: email is unauthenticated request body data, session.js:198. B2G ruled out: no length cap or linear-time regex before the test at session.js:181; the only guard, email !== "" at session.js:180, does not bound length.

**Fix:** Cap email length (254) before testing and use a non-overlapping pattern such as /^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/.

Merged from: res-002

### [auth-004] Deploy seeds an admin and two user accounts with passwords fixed in the source, and login accepts them

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-1391](https://cwe.mitre.org/data/definitions/1391.html) |
| Location | `artifacts/db-reset.js:18` |
| Hunter | auth-and-secrets |

**Evidence:** artifacts/db-reset.js:15-20 {"userName": "admin", "password": "Admin_123", "isAdmin": true}; app.json:13 "postdeploy": "node artifacts/db-reset.js".

**Data-flow path:**

   1. `artifacts/db-reset.js:18` (source): admin user, password Admin_123, isAdmin true (also user1 :27, user2 :35)
   2. `app.json:13` (step): postdeploy runs node artifacts/db-reset.js with NODE_ENV production
   3. `docker-compose.yml:9` (step): web service runs db-reset before npm start
   4. `app/data/user-dao.js:61` (sink): login compares submitted password to the stored literal

**Why it matters:** The seed script is not test-only: app.json:13 runs it as the production postdeploy hook and docker-compose.yml:9 runs it on every container start, so every deployment has an administrator with a published password, plus two user accounts. Login (user-dao.js:75, :61) accepts these as stored, and admin login redirects to /benefits (session.js:117). Nothing forces a password change on first login. Pair check: bad. G2B ruled out: the credentials are fixed literals reachable by any caller at POST /login (index.js:34). B2G ruled out: no first-login change, no disable flag and no env-supplied admin password anywhere on the path.

**Fix:** Remove the fixed passwords from artifacts/db-reset.js and stop running it from app.json postdeploy and the docker-compose command; if a first admin is needed, take a random password from an environment variable and force a change on first login.

Merged from: auth-004, cry-002, cry-003, cry-004

### [web-019] Template autoescaping is disabled app-wide, so request and stored values reach 14 render sites as raw HTML (reflected and stored XSS)

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) |
| Location | `server.js:137` |
| Hunter | web-output |

**Evidence:** server.js:135-142 swig.setDefaults({autoescape: false}). Sinks closed by restoring it: allocations.js:25 (reflected req.params.userId into allocations.html:15 and layout.html:56 attributes via a GET link; stored names at allocations.html:35) [web-003]; benefits.js:19 and :51 (every non-admin user's names and benefitStartDate, which any user can set for any userId, shown to the admin) [web-013, web-014]; profile.js:33, :65, :100 [web-006, web-004, web-007]; session.js:82, :91 login userName [web-008, web-009]; session.js:214, :239, :249 signup fields [web-011, web-012, web-010]; session.js:269 dashboard [web-015]; contributions.js:21, :70 [web-016, web-017]. All are HTML body or double-quoted attribute contexts printed with {{ }}.

**Data-flow path:**

   1. `app/routes/benefits.js:33` (source): req.body.benefitStartDate (any userId, no admin check)
   2. `app/data/benefits-dao.js:28` (step): $set benefitStartDate stored as typed
   3. `app/routes/benefits.js:15` (step): getAllNonAdminUsers returns stored docs
   4. `server.js:137` (step): autoescape: false for every swig render
   5. `app/views/benefits.html:57` (sink): value="{{user.benefitStartDate}}" quoted attribute, shown to the admin

**Why it matters:** CWE-116 is used here, not CWE-79, because this finding is about the missing encoding control, not one injection point; triage may merge it into the CWE-79 findings it enables. swig escapes output by default; server.js:135-142 turns that off for every template. This setting is the shared root cause of web-003, web-004 and web-006 to web-017. It runs after routes(app, db) (server.js:132), but routes only register handlers, so the setting is in force before the first request. Restoring autoescape fixes the HTML body and quoted attribute cases but not the href case (web-005) or the marked output (web-018). Pair check: bad. G2B ruled out: the setting applies to all request data rendered by the templates listed above, for example req.params.userId at allocations.js:18. B2G ruled out: no per-template autoescape tag or escape filter appears in app/views (no \|e or \|escape uses).

**Fix:** Remove autoescape:false at server.js:137 so swig HTML-escapes every {{ }} output (escapes quotes too), and mark only the trusted environmentalScripts output with |safe.

Merged from: web-019, web-003, web-004, web-006, web-007, web-008, web-009, web-010, web-011, web-012, web-013, web-014, web-015, web-016, web-017
