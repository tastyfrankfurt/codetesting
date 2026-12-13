_Part of retireeasy-report.md, section: Findings_

### [inf-003] db-reset script prints seed user passwords to the console and Grunt output

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-532](https://cwe.mitre.org/data/definitions/532.html) |
| Location | `artifacts/db-reset.js:99` |
| Hunter | info-exposure |

**Evidence:** db-reset.js:99 USERS_TO_INSERT.forEach((user) =&gt; console.log(JSON.stringify(user))); db-reset.js:58 console.log(JSON.stringify(res));

**Data-flow path:**

   1. `artifacts/db-reset.js:18` (source): USERS_TO_INSERT holds plaintext passwords (Admin_123 for the admin account)
   2. `artifacts/db-reset.js:99` (step): USERS_TO_INSERT.forEach(user =&gt; console.log(JSON.stringify(user)))
   3. `artifacts/db-reset.js:58` (step): parseResponse logs JSON.stringify(res) of users.insertMany, whose ops repeat the user documents with passwords (called at :110)
   4. `Gruntfile.js:173` (sink): grunt db-reset re-emits the script's stdout via grunt.log.ok(stdout)

**Why it matters:** Running the shipped db-reset task (Gruntfile.js:158-178) logs every seed user document, including the plaintext admin password, twice: once directly (:99) and once inside the insertMany result (:58 via :110). Grunt then re-prints the whole stdout (Gruntfile.js:173). Readers: operators and anyone who sees the CI or deployment output where the reset runs. These are the live login credentials the app checks with plaintext comparison (user-dao.js:61,75). The seed literals themselves are owned by crypto-and-secrets; this finding covers the log lines. Severity is low because the script is an operator tool, not a request path. Pair check: bad. G2B ruled out: the logged objects contain the password field (db-reset.js:18,27,35). B2G ruled out: JSON.stringify prints every field, with no masking at db-reset.js:58 or :99 or at Gruntfile.js:173.

**Fix:** Log only counts in db-reset.js (drop the JSON.stringify of seed users at :99 and of the insertMany result at :58/:110).

Merged from: inf-003

### [web-020] Session cookie issued without Secure (and without SameSite) over plain HTTP

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-614](https://cwe.mitre.org/data/definitions/614.html) |
| Location | `server.js:78` |
| Hunter | web-output |

**Evidence:** app.use(session({ secret: cookieSecret, saveUninitialized: true, resave: true })) with no cookie options; http.createServer(app) at server.js:145

**Data-flow path:**

   1. `server.js:78` (source): session() without cookie options

**Why it matters:** express-session is configured with no cookie block (server.js:78-102), so connect.sid has the defaults: HttpOnly true, Secure false, no SameSite. The app listens over plain HTTP (server.js:145), so the session id travels in clear text, and with no SameSite and no CSRF middleware cross-site form posts carry the cookie (this enables the POST-based findings above). HttpOnly is on by default, so CWE-1004 does not apply. A TLS proxy outside the repository would not add Secure. Pair check: bad. G2B ruled out: the cookie is the authentication session id (req.session.userId, session.js:116), so it is sensitive. B2G ruled out: no cookie: { secure: true } option anywhere in server.js:78-102.

**Fix:** Configure cookie: {secure: true, httpOnly: true, sameSite: 'lax'} and serve over TLS (set trust proxy behind a TLS terminator).

Merged from: web-020

### [inj-008] NODE_ENV or grunt task argument concatenated into a shell command in the db-reset task

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | needs-human |
| CWE | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) |
| Location | `Gruntfile.js:165` |
| Hunter | injection |

**Evidence:** var cmd = ... "NODE_ENV=" + finalEnv + " "; exec(cmd + "node artifacts/db-reset.js", ...)

**Data-flow path (flow-35):**

   1. `Gruntfile.js:158` (source): db-reset task arg (flow-36)
   2. `Gruntfile.js:159` (step): finalEnv = process.env.NODE_ENV \|\| arg \|\| 'development'
   3. `Gruntfile.js:163` (step): cmd = 'NODE_ENV=' + finalEnv + ' '
   4. `Gruntfile.js:165` (sink): child_process.exec(cmd + 'node artifacts/db-reset.js') runs via /bin/sh

**Why it matters:** child_process.exec runs its string through a shell, and finalEnv comes from the NODE_ENV environment variable or the grunt CLI argument (grunt db-reset:&lt;arg&gt;), so a value like 'x; curl ... \| sh;' runs extra commands. Assumption (hence medium): someone other than the operator can set NODE_ENV or the task argument, e.g. a CI job that takes an env value from a pull request or deploy form. In a normal developer shell, the person who can set these can already run commands, so rated low. Fix: pass env via exec's options.env and allowlist the environment name. Pair check: bad. G2B ruled out: env-read and cli-arg are untrusted sources per knowledge/cwe/injection/index.md (Gruntfile.js:159). B2G ruled out: no allowlist of environment names before the shell sink at Gruntfile.js:165.

**Fix:** No fix guidance recorded yet.

Merged from: inj-008

### [inf-001] Global error handler renders the raw error object to the client

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | confirmed |
| CWE | [CWE-209](https://cwe.mitre.org/data/definitions/209.html) |
| Location | `app/routes/error.js:10` |
| Hunter | info-exposure |

**Evidence:** error.js:9-12 res.status(500); res.render("error-template", { error: err }); error-template.html:11 &lt;br&gt;{{error}}

**Data-flow path:**

   1. `app/routes/allocations.js:24` (source): DB error from getByUserIdAndThreshold ($where built from req.query.threshold) passed to next(err)
   2. `app/routes/session.js:100` (step): second source: any validateLogin error other than noSuchUser/invalidPassword passed to next(err), reachable without login
   3. `app/routes/index.js:82` (step): app.use(ErrorHandler) registered as the only error handler
   4. `app/routes/error.js:10` (step): res.render("error-template", { error: err })
   5. `app/views/error-template.html:11` (sink): {{error}} printed, autoescape off (server.js:137)

**Why it matters:** Every route callback forwards DB errors with next(err) (profile.js:21,93, benefits.js:17,37,40, session.js:21,100,210,222,267, allocations.js:24, memos.js:14,26, contributions.js:18,67). The only error middleware (index.js:82) renders the whole error object into error-template.html:11. String conversion gives the error name and message, so MongoDB driver and server messages reach the browser. That includes $where JavaScript errors an attacker can trigger with a crafted threshold at allocations.js:24, and query errors from operator-object login input at session.js:100. Readers: the anonymous client for /login and /signup, and any logged-in user for the other routes. Assumption (hence medium): swig prints the Error through toString, so the message is shown but the stack is not. The stack goes only to the server console (error.js:8). Pair check: bad. G2B ruled out: err comes from driver or query failures shaped by request input (allocations.js:18-24, session.js:57-100), not from a fixed string. B2G ruled out: no mapping to a generic message, error.js:10 passes err unchanged, and autoescape:false at server.js:137 means nothing is filtered.

**Fix:** Render a generic error page with a reference id and keep err.message and err.stack in the server log only.

Merged from: inf-001

### [cry-007] RSA private key committed and shipped in the image

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | needs-human |
| CWE | [CWE-321](https://cwe.mitre.org/data/definitions/321.html) |
| Location | `artifacts/cert/server.key:1` |
| Hunter | crypto-and-secrets |

**Evidence:** artifacts/cert/server.key begins -----BEGIN RSA PRIVATE KEY----- (891 bytes, about a 1024-bit key), alongside server.crt; .dockerignore does not exclude artifacts/.

**Why it matters:** A private key in the repository is compromised for any TLS endpoint that uses it or its certificate. No in-scope code loads it (server.js:145 serves plain http only), so the impact depends on whether server.crt is deployed elsewhere. Assumption: the key may be used by a TLS terminator outside this code, so confidence is medium. The file size suggests a weak RSA key of about 1024 bits. Pair check: bad. G2B ruled out: the key material is a literal file in the source tree, not one provisioned at deploy (artifacts/cert/server.key:1). B2G ruled out: no encryption or passphrase on the PEM (no Proc-Type: ENCRYPTED header).

**Fix:** No fix guidance recorded yet.

Merged from: cry-007

### [inj-009] NODE_ENV selects which JavaScript file require() loads at startup

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | needs-human |
| CWE | [CWE-114](https://cwe.mitre.org/data/definitions/114.html) |
| Location | `config/config.js:8` |
| Hunter | injection |

**Evidence:** require(path.resolve(__dirname + "/../config/env/" + finalEnv.toLowerCase() + ".js"))

**Data-flow path (flow-37):**

   1. `config/config.js:5` (source): finalEnv = process.env.NODE_ENV \|\| 'development'
   2. `config/config.js:8` (sink): require(path.resolve(__dirname + '/../config/env/' + finalEnv.toLowerCase() + '.js'))

**Why it matters:** NODE_ENV is joined into a require() path with no allowlist, so '../../somewhere/evil' loads and runs any .js file the process can read. path.resolve normalises but does not confine the path. Assumption (hence medium): an attacker can set the process environment (e.g. an app.json or Heroku config var editable by a less trusted role). Whoever controls the environment usually already controls the process, so rated low. Fix: allowlist {development, test, production}. Pair check: bad. G2B ruled out: the name comes from an env var, which counts as a source, not a constant (config/config.js:5). B2G ruled out: no allowlist or base-directory check before require at config/config.js:8.

**Fix:** No fix guidance recorded yet.

Merged from: inj-009, pth-001
