# Intake: retireeasy

Target path: `targets/retireeasy/` (slug `retireeasy`). Read as text only, never run or installed.

## Scope

Everything under `targets/retireeasy/` except the exclusions below. Unattended run: the
scope checkpoint (step 5) was decided by the agent from the caller's brief, which set the
scope as "everything except vendored or minified third-party code and package-lock.json".
No focus areas were requested, so all first-party code is in scope with equal weight.

In scope: server code (`server.js`, `config/`, `app/routes/`, `app/data/`), support scripts
(`artifacts/db-reset.js`, `Gruntfile.js`), first-party browser JS
(`app/assets/js/chart/chart-data-morris.js`), Swig templates (`app/views/*.html`), and
build/deploy files (`package.json`, `Dockerfile`, `docker-compose.yml`, `app.json`,
`Procfile`, `nodemon.json`, `cypress.json`) plus the committed key material in
`artifacts/cert/`.

## Languages

| Language | Files | Lines |
|----------|-------|-------|
| JavaScript (Node.js: server, config, routes, DAOs, support scripts) | 25 (`server.js`, 5 config, 10 routes, 7 DAOs, `db-reset.js`, `Gruntfile.js`) | 1,856 |
| JavaScript (browser, first-party) | 1 (`app/assets/js/chart/chart-data-morris.js`) | 120 |
| HTML / Swig templates | 11 (`app/views/*.html`) | 978 |
| JSON / YAML / Docker / config | `package.json` 65, `app.json` 29, `docker-compose.yml` 17, `Dockerfile` 18, `nodemon.json` 7, `cypress.json` 10, `.jshintrc` 39, `Procfile` 1 | 186 |
| PEM key material | `artifacts/cert/server.crt` 13, `artifacts/cert/server.key` 15 | 28 |

Server JS breakdown (lines): `server.js` 157; `config/config.js` 15, `config/env/all.js` 14,
`development.js` 14, `production.js` 1, `test.js` 8; routes `index.js` 85, `session.js` 277,
`profile.js` 111, `contributions.js` 80, `benefits.js` 57, `allocations.js` 34, `memos.js` 37,
`research.js` 38, `tutorial.js` 39, `error.js` 15; data `user-dao.js` 123,
`allocations-dao.js` 114, `profile-dao.js` 113, `contributions-dao.js` 86,
`benefits-dao.js` 43, `memos-dao.js` 39, `research-dao.js` 27; support
`artifacts/db-reset.js` 135, `Gruntfile.js` 194.

## Frameworks

From `package.json` (no lockfile read):

| Library | Version | Role |
|---------|---------|------|
| express | ^4.13.4 | HTTP framework |
| express-session | ^1.13.0 | Sessions (MemoryStore default, no store configured) |
| body-parser | ^1.15.1 | JSON and urlencoded body parsing |
| consolidate + swig | ^0.14.1 / ^1.4.2 | Template engine (`.html` views) |
| mongodb | ^2.1.18 | Native MongoDB driver (no ODM) |
| marked | 0.3.5 | Markdown rendering in memos template |
| needle | 2.2.4 | Outbound HTTP client (research route) |
| node-esapi | 0.0.1 | HTML encoding (profile) |
| bcrypt-nodejs | 0.0.3 | Imported in user-dao, not called |
| helmet, csurf, dont-sniff-mimetype | declared | Declared but never required in code |
| serve-favicon, underscore, forever | declared | favicon, config helper (imported, unused), process runner in Procfile |

Dev tooling: grunt (+ plugins), mocha, cypress, nodemon, zaproxy, selenium-webdriver.
`grunt-if` is pulled from a GitHub tarball URL, `grunt-env` pinned to `latest`.
Runtime image: `node:12-alpine`; database `mongo:4.4` (docker-compose).

## Entry Points

| # | File:line | Kind | Description |
|---|-----------|------|-------------|
| 1 | `server.js:30` | init | App start: `MongoClient.connect`, middleware, session, view engine, `routes(app, db)`, `http.createServer().listen(port)` at :145 |
| 2 | `app/routes/index.js:30` | http-route | GET `/` -> `sessionHandler.displayWelcomePage` |
| 3 | `app/routes/index.js:33` | http-route | GET `/login` -> `displayLoginPage` |
| 4 | `app/routes/index.js:34` | http-route | POST `/login` -> `handleLoginRequest` |
| 5 | `app/routes/index.js:37` | http-route | GET `/signup` -> `displaySignupPage` |
| 6 | `app/routes/index.js:38` | http-route | POST `/signup` -> `handleSignup` |
| 7 | `app/routes/index.js:41` | http-route | GET `/logout` -> `displayLogoutPage` |
| 8 | `app/routes/index.js:44` | http-route | GET `/dashboard` (isLoggedIn) -> `displayWelcomePage` |
| 9 | `app/routes/index.js:47` | http-route | GET `/profile` (isLoggedIn) -> `displayProfile` |
| 10 | `app/routes/index.js:48` | http-route | POST `/profile` (isLoggedIn) -> `handleProfileUpdate` |
| 11 | `app/routes/index.js:51` | http-route | GET `/contributions` (isLoggedIn) -> `displayContributions` |
| 12 | `app/routes/index.js:52` | http-route | POST `/contributions` (isLoggedIn) -> `handleContributionsUpdate` |
| 13 | `app/routes/index.js:55` | http-route | GET `/benefits` (isLoggedIn only) -> `displayBenefits` |
| 14 | `app/routes/index.js:56` | http-route | POST `/benefits` (isLoggedIn only) -> `updateBenefits` |
| 15 | `app/routes/index.js:63` | http-route | GET `/allocations/:userId` (isLoggedIn) -> `displayAllocations` |
| 16 | `app/routes/index.js:66` | http-route | GET `/memos` (isLoggedIn) -> `displayMemos` |
| 17 | `app/routes/index.js:67` | http-route | POST `/memos` (isLoggedIn) -> `addMemos` |
| 18 | `app/routes/index.js:70` | http-route | GET `/learn` (isLoggedIn) -> inline redirect handler |
| 19 | `app/routes/index.js:76` | http-route | GET `/research` (isLoggedIn) -> `displayResearch` |
| 20 | `app/routes/tutorial.js:8` | http-route | GET `/tutorial/` (mounted at index.js:79, no auth) |
| 21 | `app/routes/tutorial.js:31` | http-route | GET `/tutorial/p1`..`/tutorial/p12` (loop-registered, no auth) |
| 22 | `app/routes/index.js:82` | event | Express error middleware `errorHandler` (`app/routes/error.js:3`) |
| 23 | `server.js:121` | http-route | `express.static` serving `app/assets/` (includes vendor JS) |
| 24 | `artifacts/db-reset.js:63` | cli | DB seed script; run by docker-compose `command`, `app.json` `postdeploy`, Grunt `db-reset` |
| 25 | `Gruntfile.js:14` | task | Grunt tasks (`db-reset` uses `child_process.exec` at :165, `retire` fetches remote repos) |
| 26 | `app/assets/js/chart/chart-data-morris.js:1` | event | Browser jQuery ready handler (static chart data) |
| 27 | `app.json:13` | init | Heroku `postdeploy` hook runs `node artifacts/db-reset.js` |
| 28 | `docker-compose.yml:9` | init | `web` service shell command: wait for mongo, run db-reset, `npm start` |

In the data-flow map: entries 2-19 are `ep-1`..`ep-18`, the `/tutorial` mount is `ep-19`, entries 20-21 are `ep-20`..`ep-21`, entry 1 is `ep-22`, 22 is `ep-23`, 23-28 are `ep-24`..`ep-29`.

Middleware also of interest: `isLoggedInMiddleware` (`session.js:36`), `isAdminUserMiddleware`
(`session.js:25`, defined and assigned at `index.js:27` but never attached to a route).

Missing referenced files (not in the tree): views `tutorial/p1`..`p12`, `/js/tour/redirects-steps.js`
(layout.html:122), `test/` directory used by Gruntfile and cypress.json.

## Exclusions

| Path | Reason |
|------|--------|
| `app/assets/vendor/**` (jquery.min.js, html5shiv.js, bootstrap/*, chart/morris-0.4.3.min.js, chart/raphael-min.js, theme/sb-admin.css, theme/font-awesome/**) | Vendored / minified third-party code (per brief) |
| `package-lock.json` | Lockfile (per brief) |
| `app/assets/favicon.ico`, `app/assets/images/*.png` | Binaries |
| `LICENSE` | Licence text, no code |
| `.gitignore`, `.dockerignore`, `.jshintignore`, `.jshintrc` | Tool config, read for context only, no sinks |
| `node_modules/` | Not present in the tree |

`artifacts/cert/server.key` is in scope as a committed secret only (not parsed as code).
