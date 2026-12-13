# Data-flow map summary: retireeasy

Languages: javascript

## Counts

| Section | Count | Kinds |
|---------|-------|-------|
| entry_points | 29 | http-route 22, init 3, event 2, cli 1, task 1 |
| sources | 33 | http-input 13, random 7, db-read 7, env-read 4, network-read 1, cli-arg 1 |
| sinks | 96 | http-response 38, sql-query 19, credential-use 14, log-write 8, regex-test 6, code-eval 5 |
| sanitisers | 16 | type-convert 9, length-check 4, encode 2, range-check 1 |
| flows | 44 | cross-file 16, direct 7, copy 6, via-storage 6, cross-function 3, via-async 2 |
| external_calls | 14 | url-literal 5, http-request 4, download-exec 3, socket-connect 2 |
| unreached | 4 | unreferenced-function 3, unreachable-branch 1 |

## Flows

| Id | Source | Sink | Pattern | Sanitisers | Confidence |
|----|--------|------|---------|------------|------------|
| flow-1 | http-input `app/routes/contributions.js:32` | code-eval `app/routes/contributions.js:32` | direct | none | high |
| flow-2 | http-input `app/routes/contributions.js:33` | code-eval `app/routes/contributions.js:33` | direct | none | high |
| flow-3 | http-input `app/routes/contributions.js:34` | code-eval `app/routes/contributions.js:34` | direct | none | high |
| flow-4 | http-input `app/routes/contributions.js:32` | sql-query `app/data/contributions-dao.js:28` | cross-file | range-check | high |
| flow-5 | http-input `app/routes/contributions.js:32` | http-response `app/routes/contributions.js:70` | cross-file | range-check | medium |
| flow-6 | http-input `app/routes/index.js:72` | http-response `app/routes/index.js:72` | direct | none | high |
| flow-7 | http-input `app/routes/research.js:15` | http-request `app/routes/research.js:16` | copy | none | high |
| flow-8 | http-input `app/routes/research.js:14` | http-request `app/routes/research.js:16` | copy | none | high |
| flow-9 | network-read `app/routes/research.js:16` | http-response `app/routes/research.js:25` | via-async | none | high |
| flow-10 | http-input `app/routes/research.js:15` | http-response `app/routes/research.js:25` | via-async | none | medium |
| flow-11 | http-input `app/routes/allocations.js:21` | sql-query `app/data/allocations-dao.js:78` | cross-file | none | high |
| flow-12 | http-input `app/routes/allocations.js:18` | sql-query `app/data/allocations-dao.js:78` | cross-file | type-convert | high |
| flow-13 | http-input `app/routes/allocations.js:18` | http-response `app/routes/allocations.js:25` | via-framework | none | high |
| flow-14 | db-read `app/data/allocations-dao.js:86` | http-response `app/routes/allocations.js:25` | via-storage | none | medium |
| flow-15 | http-input `app/routes/session.js:57` | sql-query `app/data/user-dao.js:91` | cross-file | none | high |
| flow-16 | http-input `app/routes/session.js:57` | credential-use `app/data/user-dao.js:61` | cross-file | none | high |
| flow-17 | http-input `app/routes/session.js:57` | log-write `app/routes/session.js:64` | direct | none | high |
| flow-18 | http-input `app/routes/session.js:57` | http-response `app/routes/session.js:82` | via-framework | none | high |
| flow-19 | http-input `app/routes/session.js:57` | credential-use `app/routes/session.js:116` | cross-file | none | medium |
| flow-20 | http-input `app/routes/session.js:198` | sql-query `app/data/user-dao.js:104` | cross-file | none | high |
| flow-21 | http-input `app/routes/session.js:198` | sql-query `app/data/user-dao.js:45` | cross-file | length-check, length-check, length-check, length-check | high |
| flow-22 | http-input `app/routes/session.js:198` | regex-test `app/routes/session.js:181` | cross-function | none | high |
| flow-23 | http-input `app/routes/session.js:198` | http-response `app/routes/session.js:249` | via-container | none | high |
| flow-24 | http-input `app/routes/profile.js:50` | sql-query `app/data/profile-dao.js:78` | cross-file | type-convert | high |
| flow-25 | http-input `app/routes/profile.js:50` | regex-test `app/routes/profile.js:61` | direct | none | high |
| flow-26 | http-input `app/routes/profile.js:50` | http-response `app/routes/profile.js:65` | copy | none | high |
| flow-27 | http-input `app/routes/profile.js:50` | http-response `app/views/profile.html:78` | copy | none | high |
| flow-28 | db-read `app/routes/profile.js:20` | http-response `app/routes/profile.js:33` | via-storage | encode | high |
| flow-29 | http-input `app/routes/memos.js:13` | sql-query `app/data/memos-dao.js:23` | cross-file | none | high |
| flow-30 | db-read `app/routes/memos.js:25` | http-response `app/views/memos.html:31` | via-storage | encode | high |
| flow-31 | http-input `app/routes/benefits.js:33` | sql-query `app/data/benefits-dao.js:24` | cross-file | type-convert | high |
| flow-32 | db-read `app/routes/benefits.js:15` | http-response `app/routes/benefits.js:19` | via-storage | none | high |
| flow-33 | db-read `app/routes/session.js:266` | http-response `app/routes/session.js:269` | via-storage | none | high |
| flow-34 | db-read `app/routes/contributions.js:17` | http-response `app/routes/contributions.js:21` | via-storage | none | medium |
| flow-35 | env-read `Gruntfile.js:159` | os-command `Gruntfile.js:165` | copy | none | high |
| flow-36 | cli-arg `Gruntfile.js:158` | os-command `Gruntfile.js:165` | copy | none | high |
| flow-37 | env-read `config/config.js:5` | code-eval `config/config.js:8` | direct | none | high |
| flow-38 | env-read `config/env/all.js:3` | socket-connect `server.js:30` | cross-file | none | high |
| flow-39 | env-read `config/env/all.js:3` | socket-connect `artifacts/db-reset.js:63` | cross-file | none | high |
| flow-40 | env-read `config/env/all.js:3` | log-write `config/config.js:13` | cross-file | none | high |
| flow-41 | random `app/routes/session.js:16` | sql-query `app/data/allocations-dao.js:29` | cross-file | none | high |
| flow-42 | random `app/data/user-dao.js:51` | sql-query `app/data/user-dao.js:45` | cross-function | none | high |
| flow-43 | random `artifacts/db-reset.js:113` | sql-query `artifacts/db-reset.js:127` | via-container | none | high |
| flow-44 | db-read `app/data/user-dao.js:91` | credential-use `app/data/user-dao.js:61` | cross-function | none | high |

## Hunter hints

CWE-1004 (1), CWE-113 (9), CWE-116 (1), CWE-117 (10), CWE-1333 (8), CWE-208 (3), CWE-209 (41), CWE-22 (3), CWE-256 (7), CWE-259 (3), CWE-287 (2), CWE-319 (4), CWE-321 (2), CWE-384 (4), CWE-400 (8), CWE-427 (2), CWE-506 (1), CWE-532 (10), CWE-538 (1), CWE-601 (9), CWE-613 (1), CWE-614 (1), CWE-639 (25), CWE-73 (2), CWE-78 (4), CWE-79 (49), CWE-798 (9), CWE-829 (2), CWE-89 (26), CWE-916 (4), CWE-918 (4), CWE-94 (11), CWE-943 (31), CWE-95 (7)

## External calls

- http-request `app/routes/research.js:16` in `displayResearch`: `needle.get(url) where url = req.query.url + req.query.symbol (default form value`
- socket-connect `server.js:30` in `<module>`: `MongoClient.connect(db) - db = process.env.MONGODB_URI || mongodb://localhost:27`
- socket-connect `artifacts/db-reset.js:63` in `<module>`: `MongoClient.connect(db) - same destination as ext-2`
- http-request `Gruntfile.js:136` in `grunt.initConfig retire`: `jsRepository: https://raw.github.com/bekk/retire.js/master/repository/jsreposito`
- http-request `Gruntfile.js:137` in `grunt.initConfig retire`: `nodeRepository: https://raw.github.com/bekk/retire.js/master/repository/npmrepos`
- download-exec `Gruntfile.js:111` in `if.testSecurityDependenciesInstalled`: `ifFalse: npm-install:chromedriver@^2.21.2 (installs package from registry during`
- download-exec `package.json:51` in `devDependencies`: `"grunt-if": "https://github.com/binarymist/grunt-if/tarball/master" (unpinned ta`
- download-exec `Dockerfile:5` in `build stage 1`: `RUN npm install --production --no-cache (registry fetch at image build; base ima`
- http-request `config/env/development.js:11` in `environmentalScripts`: `browser loads http://<page host>:35729/livereload.js via injected script (plain `
- url-literal `config/env/development.js:3` in `<module>`: `zapHostName 192.168.56.20, zapPort 8080, zapApiKey at :6 (ZAP proxy; no in-scope`
- url-literal `config/env/test.js:3` in `<module>`: `zapHostName 192.168.56.20, zapPort 8080 (same as ext-10)`
- url-literal `app/views/research.html:17` in `research template`: `hidden input url=https://finance.yahoo.com/quote/ (client-controlled default des`
- url-literal `app/views/layout.html:62` in `layout template`: `/learn?url=https://www.khanacademy.org/... (destination passed through the /lear`
- url-literal `docker-compose.yml:8` in `web.environment`: `MONGODB_URI: mongodb://mongo:27017/RetireEasy (internal compose service, unauthe`

## Unreached

- `isAdminUserMiddleware` `app/routes/session.js:25` (unreferenced-function)
- `getBySymbol` `app/data/research-dao.js:13` (unreferenced-function)
- `searchCriteria` `app/data/research-dao.js:15` (unreferenced-function)
- `GET /tutorial/<page>` `app/routes/tutorial.js:33` (unreachable-branch)

## Notes and gaps

- Unattended run: scope checkpoint decided by the agent per caller brief; exclusions listed in stages/01-intake/output/retireeasy-intake.md (app/assets/vendor/**, package-lock.json, binaries).
- Kind 'regex-test' (snk-75..snk-80) is not in knowledge/juliet/source-sink-kinds.md: no kind covers regex evaluation of input (ReDoS, CWE-1333, resource-and-errors family). The validator WARNs on each; kept deliberately so the resource-and-errors hunter can find them.
- MongoDB operations use kind 'sql-query' (closest vocabulary kind) with CWE-943 first in cwe_hints. bodyParser.json() at server.js:71 lets any req.body field be an object or array, so string-looking inputs can carry MongoDB operators ($ne, $gt, $where) into filters (flow-15, flow-20) or $set documents (flow-24).
- Templates: res.render sinks are kind http-response. swig.setDefaults({ autoescape: false }) at server.js:137 (snk-97) runs after routes(app, db) but before any request, so it applies to every render. Template lines are cited as path hops. Templates reference {{csrftoken}} but csurf is declared in package.json and never required; helmet and dont-sniff-mimetype are also declared and never used.
- environmentalScripts (config/env/development.js:11, snk-20) is injected unescaped into every page via layout.html:126 / login.html:146 / signup.html:126 in development; production.js is empty so the list is [] there.
- Session: express-session with hardcoded secret (snk-82), default MemoryStore, no cookie options (no secure, httpOnly defaults), saveUninitialized true (snk-81). Login sets req.session.userId without regenerate (snk-13); signup regenerates (session.js:234). req.session.userId is server-side state, not treated as a source.
- Authorization shape for hunters: /benefits GET and POST use isLoggedIn only; /allocations/:userId uses the URL userId, not the session userId (flow-12, flow-13).
- Crypto: no crypto API is called. config cryptoKey/cryptoAlgo 'aes256' (config/env/all.js:9-10) and hostName are never read; bcrypt-nodejs is required at app/data/user-dao.js:1 but never called; passwords stored and compared in plaintext (snk-90, snk-91).
- allocations-dao.js update(): callback(err, null) at :53 runs after the success branch too (double callback); benefits-dao getAllNonAdminUsers ignores err (:20); handleSignup calls prepareUserData(user, next) whose next(err) may fire after the response. Recorded for resource-and-errors, not as flows.
- Error path: errorHandler (error.js:3) logs err.message/err.stack (snk-70, snk-71) and renders the whole err into error-template.html:11 (snk-28, snk-46). Error objects may carry input (user-dao.js:84 builds 'User: ' + user). Not traced as a source.
- DAO constructors' 'called without new' branches (e.g. allocations-dao.js:10) never run: every call site uses new. Guards are not constant, so they are not listed as unreachable-branch.
- External: Gruntfile.js:105 github.com issue URL is a log message only (dropped). package.json:63 repository https://example.invalid/retireeasy is metadata (dropped). package.json:36 script docker-mongo pulls mongo:latest and grunt-env is pinned to 'latest' (package.json:50); docker-compose uses image mongo:4.4. Gruntfile.js:147 loads grunt-nodemon which is not in devDependencies.
- Missing files referenced by code: app/views/tutorial/*, app/assets/js/tour/redirects-steps.js (layout.html:122), test/ (Gruntfile, cypress.json). Paths into them could not be traced.
- artifacts/cert/server.key is a committed RSA private key (snk-89); server.js serves only plain http (createServer at :145), the key is not loaded by in-scope code.
- PORT (src-23) reaches only http.createServer().listen at server.js:145; no sink, no flow. Random sources src-3, src-4, src-17, src-21 share paths with flow-42, flow-41, flow-43 and are not given separate flows.
- Client-side: chart-data-morris.js uses static data only; login.html inline script touches document.cookie with constants. No browser source-to-sink flows in first-party JS.
- app.json is not valid JSON (stray quotes in env.NPM_CONFIG_ONLY.description, line 25); the postdeploy hook (snk-96, ep-28) is read as text.
