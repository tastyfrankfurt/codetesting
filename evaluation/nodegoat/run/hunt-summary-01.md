# Hunt summary: retireeasy

| Hunter | Status | critical | high | medium | low | info | Suppressed |
|--------|--------|---|---|---|---|---|------------|
| injection | ok | 3 | 1 | 1 | 4 | 0 | 36 |
| web-output | ok | 0 | 6 | 13 | 2 | 0 | 19 |
| path-and-files | ok | 0 | 0 | 0 | 1 | 0 | 3 |
| crypto-and-secrets | ok | 1 | 5 | 2 | 0 | 2 | 12 |
| info-exposure | ok | 0 | 0 | 2 | 1 | 0 | 34 |
| resource-and-errors | ok | 0 | 1 | 1 | 0 | 1 | 4 |
| access-control | ok | 0 | 3 | 0 | 0 | 0 | 14 |
| auth-and-secrets | ok | 0 | 2 | 6 | 0 | 0 | 9 |
| dead-code | ok | 0 | 0 | 0 | 0 | 3 | 0 |
| malicious-code | ok | 0 | 0 | 0 | 0 | 0 | 45 |
| external-calls | ok | 1 | 0 | 0 | 5 | 10 | 8 |
| memory-lifetime | ok | 0 | 0 | 0 | 1 | 0 | 1 |
| **total** | | 5 | 18 | 25 | 14 | 16 | |

Not run: memory-buffers, numeric, concurrency, deserialization

## Cross-hunter notes

- injection: web-output: app/routes/index.js:72 GET /learn res.redirect(req.query.url) is an open redirect (CWE-601), no allowlist (flow-6).
- injection: web-output: app/views/profile.html:78 firstName in href (flow-27); memos (flow-29) and signup/profile fields stored raw and rendered later.
- injection: access-control: app/routes/index.js:63 /allocations/:userId reads any user's allocations (flow-12, no ownership check); index.js:56 POST /benefits lacks isAdmin (flow-31).
- injection: external-calls: app/routes/research.js:15-16 needle.get(req.query.url + req.query.symbol) is SSRF (CWE-918), and res.write(body) at :25 reflects the fetched body.
- injection: resource-and-errors: app/routes/profile.js:59 regex /([0-9]+)+\#/ on bankRouting is ReDoS-prone (CWE-1333).
- injection: crypto-and-secrets: app/data/user-dao.js:25 and :61 store and compare plaintext passwords; session.js:144 PASS_RE is only a 1-20 length check.
- injection: info-exposure: config/config.js:13 logs the whole config including secrets (flow-40); artifacts/db-reset.js:99 logs seed passwords (snk-73).
- injection: access-control: open self-signup (index.js:38) makes every isLoggedIn route reachable by any remote visitor; the severities of inj-001..004 assume this.
- web-output: access-control: allocations.js:18 req.params.userId selects any user's allocations with no owner check (IDOR, CWE-639); it also spreads stored XSS across users (web-003)
- web-output: access-control: index.js:55-56 GET and POST /benefits use only isLoggedIn, not isAdmin; benefits.js:30-35 lets any user set benefitStartDate for any userId
- web-output: injection: contributions.js:32-34 eval(req.body.preTax/afterTax/roth) is server-side code injection (CWE-95), flow-5 source
- web-output: injection: allocations-dao.js:78 threshold interpolated into a $where clause (CWE-943)
- web-output: injection: index.js:72 res.redirect is in the map for CWE-113; Express encodes the Location value, so no header splitting
- web-output: external-calls: research.js:16 needle.get of a user-chosen URL is SSRF (CWE-918), the same flow as web-001; config/env/development.js:11 (snk-20) loads livereload.js over http from the page host in development
- web-output: info-exposure: error.js:7-11 logs and renders the whole error object into error-template.html:11 (snk-28, snk-46), so driver errors and stack details reach the client (CWE-209)
- web-output: auth-and-secrets: no CSRF protection (csurf declared in package.json, never required; templates reference {{csrftoken}}), which makes the POST-based XSS findings (web-004, web-005, web-007 to web-011) exploitable cross-site; login does not regenerate the session (session.js:116)
- web-output: crypto-and-secrets: config/env/all.js:8 hard-coded cookieSecret used by express-session at server.js:82
- web-output: mapper: missed flows req.body -> profile.js:100 (snk-32), req.body -> session.js:239 (snk-39), req.body.benefitStartDate -> benefits.js:51 (snk-23), req.body.userName -> session.js:91 (snk-36) and session.js:214 (snk-38); all are reported here with their own flow_path
- web-output: mapper: flow-5's real XSS vector at contributions.js:70 is the stored firstName/lastName (contributions-dao.js:43), not preTax
- path-and-files: injection: config/config.js:8 require() of a path built from NODE_ENV (flow-37, snk-19) is also code loading (CWE-94/427); path-and-files reports it as CWE-73 pth-001
- path-and-files: info-exposure: server.js:121 express.static serves all of app/assets (snk-93, CWE-538 hint), so check that directory for files that should not be public
- path-and-files: info-exposure: config/config.js:12-13 logs the full merged config, which may include secrets, to the console
- crypto-and-secrets: dead-code: config/env/all.js:9-11 cryptoKey, cryptoAlgo and hostName are never read; app/data/user-dao.js:1 bcrypt-nodejs is required but never called.
- crypto-and-secrets: info-exposure: config/config.js:13 console.log(util.inspect(config)) prints cookieSecret (cry-001) and zapApiKey (cry-008/009) to stdout at startup.
- crypto-and-secrets: auth-and-secrets: server.js:78 session cookie has no secure/httpOnly options and uses MemoryStore (snk-81 cookie aspects, CWE-614/1004); covered here only for the hard-coded secret in cry-001.
- crypto-and-secrets: mapper: no node for the plain-HTTP listener server.js:145 carrying credentials (cry-010), and no flow from session.js:196 signup password to snk-91 user-dao.js:25 (cry-005).
- crypto-and-secrets: crypto-and-secrets: Math.random in app/data/user-dao.js:51-53 only generates benefitStartDate, not a security value, so it is not CWE-338.
- info-exposure: auth-and-secrets: app/routes/session.js:82-98 login returns distinct 'Invalid username' and 'Invalid password' messages (session.js:60-61), which enables user enumeration (CWE-204). Covers snk-35 (flow-18) and snk-36.
- info-exposure: access-control: app/routes/index.js:55-56 /benefits is guarded only by isLoggedIn, not isAdmin, so any user sees every non-admin user's id, name and benefit date (flow-32, snk-23).
- info-exposure: access-control: app/routes/allocations.js:18-25 userId comes from req.params, so any logged-in user can view another user's allocations and name (IDOR, flow-13, flow-14).
- info-exposure: injection: app/routes/session.js:64 (flow-17) logs userName unencoded (CWE-117). app/routes/error.js:7-8 (snk-70, snk-71) log err.message/stack, which may carry input.
- info-exposure: crypto-and-secrets: config/env/all.js:8-9 hard-codes cookieSecret and cryptoKey, config/env/development.js:6 and test.js:6 hard-code zapApiKey, and artifacts/db-reset.js:18,27,35 hard-code seed passwords. Their log exposure is inf-002 and inf-003.
- info-exposure: crypto-and-secrets: server.js:145 serves only plain HTTP (http.createServer), so SSN and bank data on /profile travel in cleartext (CWE-319).
- info-exposure: mapper: the error path from next(err) call sites to error.js:10 is not traced as a flow; inf-001 supplies its own flow_path. db-reset.js:58 and :110 also log the insertMany result containing passwords (folded into inf-003).
- info-exposure: Debug switch: config/config.js:5 defaults NODE_ENV to development, which loads development.js (livereload script injection, ZAP key) when the variable is unset. The custom error handler replaces Express's default stack page, so no stack reaches clients from this.
- resource-and-errors: Sweep: isAdminUserMiddleware (app/routes/session.js:27-28) ignores the err from getUserById but fails closed (redirects to /login unless user && user.isAdmin), so no finding.
- resource-and-errors: Sweep: handleProfileUpdate profile.updateUser callback (app/routes/profile.js:91-97) and displayProfile (profile.js:20-22) dereference doc/user without a null check; doc is null only if the session userId has no matching user. Crash risk is low; NULL dereference belongs to memory-lifetime if it wants it.
- resource-and-errors: Sweep: no try/catch, lock or handle-release sites in app/routes/session.js or app/routes/profile.js.
- access-control: Entry points compared: isLoggedIn present on /dashboard, GET+POST /profile, GET+POST /contributions, GET+POST /benefits, /allocations/:userId, GET+POST /memos, /learn, /research (index.js:44-76). No check (public by design): /, /login (GET+POST), /signup (GET+POST), /logout, /tutorial and /tutorial/p1..p12, express.static assets; GET / and /dashboard handler also redirects without a session (session.js:259). isAdmin (index.js:27) is attached to no route, so the admin-only /benefits pair lacks the role check (acc-001, acc-002). Non-HTTP entry points (db-reset script, Grunt tasks, app.json postdeploy, docker-compose) are operator-run and were not judged for privilege (privileges.md not in worklist plan).
- access-control: dead-code: app/routes/index.js:27 const isAdmin = sessionHandler.isAdminUserMiddleware is assigned but never used; session.js:25 isAdminUserMiddleware has no route use. It is the intended guard for /benefits (acc-001, acc-002).
- access-control: injection: flow-11 app/data/allocations-dao.js:78 threshold in $where can also defeat the userId term (e.g. a threshold closing the quote and adding || true), returning every user's allocations; worsens acc-003.
- access-control: injection: flow-15 app/data/user-dao.js:91 and flow-20 app/data/user-dao.js:104 take userName from the JSON body as a Mongo filter value; object operators are possible.
- access-control: auth-and-secrets: flow-21 app/data/user-dao.js:45 stores the plaintext password; user-dao.js:61 compares passwords with ===.
- access-control: external-calls: app/routes/index.js:72 /learn redirects to req.query.url (open redirect) and app/routes/research.js:15-16 fetches req.query.url + symbol with needle (SSRF); not access-control.
- access-control: mapper: snk-49 is executed by allocationsCol.find at app/data/allocations-dao.js:86; both the $where branch (:78) and the plain {userId} branch (:82) are request-keyed via flow-12.
- auth-and-secrets: Ways in: (1) POST /login (index.js:34): plaintext compare, no throttling (auth-006), user enumeration (auth-005), no session rotation (auth-001), default seeded accounts accepted (auth-004). (2) POST /signup (index.js:38): logs the new user in, rotates the session (session.js:234), weak password policy (auth-007), name-taken message enumerates. (3) Session cookie on every other route via isLoggedInMiddleware (session.js:36): signed with a default secret (auth-002), no expiry (auth-008), no CSRF (auth-003). No password reset, password change, MFA, SSO, API key or token paths exist. GET /logout destroys the server session.
- auth-and-secrets: crypto-and-secrets: flow-16, flow-44 and snk-91 store and compare passwords in plaintext (user-dao.js:25, :61); bcrypt-nodejs required at user-dao.js:1 but never called. Literal secrets: cookieSecret config/env/all.js:8 (snk-82, mechanism reported here as auth-002), cryptoKey all.js:9 (snk-83), zapApiKey development.js:6 / test.js:6 (snk-84, snk-85), private key artifacts/cert/server.key (snk-89), seeded passwords db-reset.js:18,27,35 (snk-86..88, default-account mechanism reported here as auth-004).
- auth-and-secrets: web-output: snk-81 server.js:78 session cookie has no cookie options: secure not set and the app serves plain http only (server.js:145); httpOnly relies on the express-session default (true); no sameSite.
- auth-and-secrets: access-control: isAdminUserMiddleware is defined (session.js:25) and assigned at index.js:27 but never applied; GET/POST /benefits (index.js:55-56) use only isLoggedIn although admin login lands there (session.js:117). GET /allocations/:userId (index.js:63) takes the user id from the URL.
- auth-and-secrets: injection: bodyParser.json() at server.js:71 lets POST /login send userName as an object into usersCol.findOne({ userName }) at user-dao.js:91 (CWE-943); the === password compare at user-dao.js:61 limits this to account lookup, not bypass.
- auth-and-secrets: info-exposure: session.js:64 logs every failed userName to the console; config/config.js:13 prints the full config including cookieSecret at startup.
- auth-and-secrets: dead-code: bcrypt require at app/data/user-dao.js:1 and csurf/helmet dependencies in package.json:11,16 are never used; generic errorMessage at session.js:59 is unused.
- dead-code: access-control: app/routes/index.js:55-56 GET/POST /benefits are guarded only by isLoggedIn; the admin check sessionHandler.isAdminUserMiddleware (session.js:25) is aliased at index.js:27 but never applied. session.js:117 redirects admins to /benefits and benefits.js:22,45 renders admin-only UI, so any logged-in user can view and update other users' benefits (CWE-862/285). See dead-001.
- dead-code: dead-code: app/routes/research.js:10 researchDAO unused variable (CWE-563), folded into dead-002; app/routes/index.js:27 isAdmin unused variable (CWE-563), folded into dead-001.
- malicious-code: malicious-code: no malicious-code candidates. Scans: malicious-signals found 2 encoded (zapApiKey literals, false positives, see ext-10), 0 decode-exec, 0 time-trigger, 0 magic-compare, 0 env-probe, 1 persistence, 1 listener; external-call-finder found 0 install_hooks and 1 suspicious-host URL.
- malicious-code: malicious-code: persistence signal app/routes/profile.js:1 is a false positive (the word 'Profile' in a require of ../data/profile-dao); nothing writes startup, cron, hook or shell-profile files.
- malicious-code: malicious-code: listener signal server.js:145 http.createServer(app).listen(port) is the documented app port (PORT or 4000, EXPOSE 4000 in Dockerfile, Procfile). Not a hidden listener.
- malicious-code: malicious-code: suspicious-host https://bit.ly/2KcpXdo at package-lock.json:901 is text inside the bson package's npm deprecation message, not a call.
- malicious-code: malicious-code: package-lock.json resolves 1926 packages from registry.npmjs.org and 1 from github.com (grunt-if, ext-7), all with integrity hashes; install scripts only in cypress, fsevents (optional) and nodemon. No preinstall/postinstall in package.json; app.json postdeploy runs only the local seed script.
- malicious-code: malicious-code: target looks like a deliberately vulnerable training app (eval on form input, SSRF, open redirect, plaintext passwords, unwired admin middleware) with comments stripped, which explains the long blank-line runs. Those runs hold no code (checked server.js, session.js, user-dao.js, profile-dao.js) and are not obfuscation. The vulnerabilities read as careless or teaching code, with no covert intent signal.
- malicious-code: access-control: app/routes/index.js:55-56 /benefits GET and POST use isLoggedIn only. isAdminUserMiddleware (session.js:25, unr-1) is never attached, so any user can change other users' benefit start dates.
- malicious-code: auth-and-secrets: app.json:13 postdeploy and docker-compose.yml:9 run artifacts/db-reset.js, which seeds admin/Admin_123 (artifacts/db-reset.js:18, snk-86) on deployed instances, and it re-runs on every compose start.
- malicious-code: info-exposure: config/config.js:12-13 logs the whole merged config, including cookieSecret and cryptoKey, with util.inspect at startup. mapper: no node for this log sink.
- malicious-code: external-calls: ext-7 unpinned GitHub tarball dependency grunt-if (package.json:51), and ext-6 runtime npm-install of chromedriver in the testsecurity task (Gruntfile.js:111).
- external-calls: mapper: scan `calls` list was empty (0 calls), and every map external_calls node (ext-1 to ext-14) was accounted for. One lead the map lacks: install scripts in package-lock.json (cypress at :1736, fsevents at :3294, nodemon at :7266), reported as ext-016.
- external-calls: web-output: app/routes/research.js:25 writes the fetched body unescaped as text/html, so the SSRF in ext-002 doubles as reflected XSS or content injection from any URL the attacker names.
- external-calls: web-output: app/routes/index.js:72 res.redirect(req.query.url) is an open redirect (CWE-601). The layout link at app/views/layout.html:62 (map node ext-13) feeds it.
- external-calls: crypto-and-secrets: hard-coded ZAP API key zapApiKey at config/env/development.js:6 and config/env/test.js:6, cookie secret and crypto key at config/env/all.js:8-9, plaintext seed password at artifacts/db-reset.js:18, and a private key committed at artifacts/cert/server.key (unused, since server.js:145 uses http.createServer).
- external-calls: info-exposure: config/config.js:13-14 prints the whole merged config (cookie secret, crypto key, ZAP API key) to the console at startup.
- external-calls: auth-and-secrets: the app serves login over plain HTTP (server.js:145 http.createServer). This is inbound, not an outbound call, so it is not reported here.
- external-calls: malicious-code: no covert destinations, IP-literal calls or decoded hosts found. The only suspicious-host tag (bit.ly) is upstream text in package-lock.json:901.
- external-calls: external-calls: setup's allowed domain list is not configured, so every destination was treated as unlisted. Expected-looking hosts: finance.yahoo.com, registry.npmjs.org, github.com, raw.github.com, Docker Hub.
- memory-lifetime: memory-lifetime: worklist from select_flows.py was empty (0 flows, 0 lone nodes); target is Node.js with no raw-memory escapes (no Buffer.allocUnsafe, native addons or ffi seen in the routed files). Work was limited to the cross-hunter note on app/routes/profile.js:20-22 and :91-97 plus a sweep of profile.js and profile-dao.js.
- memory-lifetime: resource-and-errors: app/routes/profile.js:22 (life-001) is also an unhandled exception in an async DB callback; the same unchecked-findOne pattern may exist in other routes (e.g. allocations, contributions, memos handlers), which this hunter did not sweep.
- memory-lifetime: mapper: no node for the null-able findOne result deref at app/routes/profile.js:22; src-29 is hinted only for CWE-209/CWE-79.
