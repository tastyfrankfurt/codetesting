_Part of retireeasy-report.md, section: Findings_

### [auth-007] Signup accepts any password of 1 to 20 characters

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-521](https://cwe.mitre.org/data/definitions/521.html) |
| Location | `app/routes/session.js:171` |
| Hunter | auth-and-secrets |

**Evidence:** session.js:144 const PASS_RE = /^.{1,20}$/; while the error at :172 claims "8 to 18 characters including numbers, lowercase and uppercase letters".

**Data-flow path:**

   1. `app/routes/session.js:144` (source): PASS_RE = /^.{1,20}$/
   2. `app/routes/session.js:171` (step): only check applied to the password
   3. `app/data/user-dao.js:25` (sink): password stored as given

**Why it matters:** The server-side policy is only a length of 1 to 20, so 'a' is a valid password, and the stated policy in the error message is not enforced. There is also no password change or reset path to strengthen it later. Pair check: bad. G2B ruled out: the password is user-chosen from req.body at session.js:196. B2G ruled out: PASS_RE at session.js:144 is the only check before addUser at session.js:220, and it enforces no length minimum above 1 or character classes.

**Fix:** Enforce the stated policy server-side (minimum 8 characters with mixed classes, or a length-plus-breached-password check) instead of /^.{1,20}$/.

Merged from: auth-007

### [inf-002] Whole configuration, including session and crypto secrets, logged at startup

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-532](https://cwe.mitre.org/data/definitions/532.html) |
| Location | `config/config.js:13` |
| Hunter | info-exposure |

**Evidence:** config.js:12-13 console.log(`Current Config:`); console.log(util.inspect(config, false, null));

**Data-flow path (flow-40):**

   1. `config/env/all.js:3` (source): db = process.env.MONGODB_URI (may embed credentials); cookieSecret and cryptoKey defined at all.js:8-9
   2. `config/config.js:10` (step): config = { ...allConf, ...envConf } (development.js adds zapApiKey; NODE_ENV defaults to development at config.js:5)
   3. `config/config.js:13` (sink): console.log(util.inspect(config, false, null))

**Why it matters:** config.js runs whenever it is required: by server.js:17 at startup, by every route module, and by artifacts/db-reset.js:10, whose stdout Grunt prints again (Gruntfile.js:173). Each time it dumps the merged config to stdout. That config holds the express-session signing secret (cookieSecret, used at server.js:82), the cryptoKey, the MongoDB URI from the MONGODB_URI environment variable, which in deployments often carries a username and password, and the ZAP API key from development.js. Readers: operators and anyone with access to the process output or the log aggregation (container logs, PaaS log drains, CI output). With cookieSecret, anyone who can read the logs can forge session cookies. The hard-coded literals are owned by crypto-and-secrets; this finding is about the log line. Every hop re-read. Pair check: bad. G2B ruled out: the logged object contains cookieSecret, cryptoKey and the env-supplied db URI (all.js:3-9), not a fixed harmless value. B2G ruled out: util.inspect prints every field, with no redaction or allowlist (config.js:13).

**Fix:** Remove the config dump at config/config.js:12-13, or log only an allowlist of non-secret keys.

Merged from: inf-002

### [cry-001] Hard-coded express-session signing secret in shipped config

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |
| Location | `config/env/all.js:8` |
| Hunter | crypto-and-secrets |

**Evidence:** cookieSecret: "sess..." (30-char literal) at config/env/all.js:8; server.js:82 secret: cookieSecret. production.js is {} so no environment overrides it.

**Data-flow path:**

   1. `config/env/all.js:8` (source): cookieSecret literal
   2. `config/config.js:10` (step): merged into config (allConf spread)
   3. `server.js:17` (step): destructured cookieSecret
   4. `server.js:82` (sink): session({ secret: cookieSecret })

**Why it matters:** The express-session cookie signing secret is a string literal in config/env/all.js, which every environment loads (config/config.js:7-10) and which ships in the Docker image (Dockerfile COPY . with no exclusion). Anyone with the source can sign arbitrary connect.sid values, which weakens session integrity, and the secret cannot be rotated without a code change. Pair check: bad. G2B ruled out: the only reaching definition is the literal at config/env/all.js:8, not process.env or a vault; production.js (empty) does not override it. B2G ruled out: no protected-source fallback or check on server.js:82.

**Fix:** Read the session secret from an environment variable or secret store, refuse to start without it, and rotate it; delete the literal from config/env/all.js.

Merged from: cry-001, auth-002

### [auth-006] No attempt limit or lockout on POST /login

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | medium |
| Status | likely |
| CWE | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) |
| Location | `app/routes/session.js:58` |
| Hunter | auth-and-secrets |

**Evidence:** index.js:34 app.post("/login", sessionHandler.handleLoginRequest); no rate-limit package in package.json and no failed-attempt counter in user-dao.js.

**Data-flow path:**

   1. `app/routes/index.js:34` (source): POST /login, no limiter middleware
   2. `app/routes/session.js:58` (sink): validateLogin called on every request

**Why it matters:** Every POST /login goes straight to validateLogin with no per-account or per-IP counter, delay or lockout; failures only render the login page (session.js:82-98). Combined with user enumeration (auth-005) and the 1-character password minimum (auth-007), online guessing is cheap. Assumption: no gateway or WAF throttles in front of the app; the repository shows none (docker-compose.yml exposes port 4000 directly). Pair check: bad. G2B ruled out: credentials come from req.body at session.js:57. B2G ruled out: no limiter in server.js middleware (lines 68-121) or on the route at index.js:34.

**Fix:** Add per-account and per-IP throttling on POST /login (for example express-rate-limit plus a failed-attempt counter with back-off).

Merged from: auth-006

### [cry-010] Login and signup credentials accepted over plain HTTP

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | medium |
| Status | likely |
| CWE | [CWE-523](https://cwe.mitre.org/data/definitions/523.html) |
| Location | `server.js:145` |
| Hunter | crypto-and-secrets |

**Evidence:** http.createServer(app).listen(port, ...) at server.js:145 is the only listener; the login and signup forms (login.html:107, signup.html:72) post passwords to it.

**Data-flow path:**

   1. `app/views/login.html:107` (source): login form POSTs password to same origin
   2. `app/routes/session.js:57` (step): password read from req.body
   3. `server.js:145` (sink): http.createServer(app).listen(port), no https server, no HSTS or redirect

**Why it matters:** The app only serves HTTP and has no TLS server, HSTS or HTTPS redirect, so passwords and session cookies cross the network in cleartext. Assumption: no TLS-terminating proxy sits in front. Heroku (app.json) does offer TLS at the edge but does not enforce it, hence medium confidence. The map has no node for the listener; this is a mapper gap. Pair check: bad. G2B ruled out: the data is real user passwords from req.body (session.js:57). B2G ruled out: no https.createServer or redirect to TLS anywhere (server.js:12, :145); the session cookie has no secure flag (server.js:78).

**Fix:** Serve over HTTPS, or enforce TLS at the proxy with an HTTP-to-HTTPS redirect and HSTS.

Merged from: cry-010
