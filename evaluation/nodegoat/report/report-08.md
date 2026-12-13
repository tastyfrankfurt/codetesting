_Part of retireeasy-report.md, section: Dead code_

### [dead-003] Tutorial routes render view files that do not exist, so the success path never runs

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | medium |
| Status | confirmed |
| CWE | [CWE-561](https://cwe.mitre.org/data/definitions/561.html) |
| Location | `app/routes/tutorial.js:33` |
| Hunter | dead-code |

**Evidence:** tutorial.js:33 return res.render(`tutorial/${page}`, { environmentalScripts }); app/views contains only allocations, benefits, contributions, dashboard, error-template, layout, login, memos, profile, research, signup .html

**Data-flow path:**

   1. `app/routes/index.js:79` (source): app.use("/tutorial", tutorialRouter)
   2. `app/routes/tutorial.js:10` (step): res.render("tutorial/p1") for GET /tutorial/
   3. `app/routes/tutorial.js:33` (step): res.render(`tutorial/${page}`) for p1..p12
   4. `server.js:118` (sink): views dir = app/views, which has no tutorial/ subfolder

**Why it matters:** The routes themselves are live (Express router mounted at index.js:79, linked from login.html:79), so this is not an uncalled function; the dead part is the successful render. server.js:117-118 sets the html engine and views to app/views; no tutorial directory or p1..p12 file exists anywhere in the target tree, so every request ends in the render error passed to the error handler. Ruled out: an alternate views path (only one app.set("views")), assets serving the pages (express.static serves app/assets, no tutorial files there). nodemon.json watches app/views/tutorial/, so the folder probably existed upstream and was stripped from this copy; confidence medium for that reason. No dangerous sink. Info.

**Fix:** No fix guidance recorded yet.

Merged from: dead-003

## External call inventory

### [ext-002] Server fetches any URL named in the research request and returns the response body to the caller

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) |
| Location | `app/routes/research.js:16` |
| Hunter | external-calls |

**Evidence:** const url = req.query.url + req.query.symbol; return needle.get(url, (error, newResponse, body) =&gt; { ... res.write(body); }

**Data-flow path (flow-7):**

   1. `app/routes/index.js:76` (source): GET /research behind isLoggedIn only; signup is open at index.js:38
   2. `app/routes/research.js:14` (step): if (req.query.symbol) gates the fetch, symbol is also attacker-chosen
   3. `app/routes/research.js:15` (step): url = req.query.url + req.query.symbol, scheme, host and port all from the query
   4. `app/routes/research.js:16` (step): needle.get(url) server-side request
   5. `app/routes/research.js:25` (sink): res.write(body) reflects the full response, so this is full-read SSRF

**Why it matters:** Any logged-in user (accounts are self-service via POST /signup) can send GET /research?url=http://&lt;internal-host&gt;:&lt;port&gt;/&symbol=x and the server issues the request and echoes the body. The url field is a hidden form input (research.html:17), so the yahoo default is only a client-side suggestion. Internal services are reachable: the MongoDB service mongo:27017 on the compose network (docker-compose.yml:8), localhost:27017 by default (config/env/all.js:3), and cloud metadata endpoints when deployed to Heroku or another cloud (app.json). That makes this critical under the hunter table. Every hop was re-read. Pair check: bad. G2B ruled out: the whole destination comes from req.query.url at app/routes/research.js:15, not a constant or an allowlist pick. B2G ruled out: no host check, no resolve-and-reject of private, loopback or link-local ranges, and no scheme check anywhere between research.js:14 and research.js:16.

**Fix:** Stop taking the URL from the client: use a fixed base https://finance.yahoo.com/quote/ and append encodeURIComponent(symbol) after validating symbol against /^[A-Z0-9.^-]{1,12}$/i.

Merged from: ext-002

### [ext-010] Build task installs an unlocked chromedriver version range at run time and runs its install script

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | likely |
| CWE | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) |
| Location | `Gruntfile.js:111` |
| Hunter | external-calls |

**Evidence:** "npm-install:chromedriver@^2.21.2". chromedriver is not in package.json or package-lock.json, so no integrity hash pins it, and the range accepts any 2.x release at least 2.21.2.

**Why it matters:** When the testsecurity task runs on a machine without chromedriver, it pulls whatever version in the range the registry serves now and runs that package's install script. The chromedriver package normally downloads a driver binary during install. No lockfile hash and no signature check covers either step. It is limited to developers or CI running `grunt testsecurity`, so severity is low. Assumption: the chromedriver install script downloads its binary. That script is not in the target.

**Fix:** Add chromedriver as an exact devDependency so package-lock.json pins it with an sha512 hash, and drop the runtime npm-install step from the testsecurity task.

Merged from: ext-010

### [ext-008] Unlisted destination: unpinned raw GitHub content on a master branch used by the build

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | likely |
| CWE | n/a |
| Location | `Gruntfile.js:136` |
| Hunter | external-calls |

**Evidence:** https://raw.github.com/bekk/retire.js/master/repository/{jsrepository,npmrepository}.json, a mutable branch path with no hash or signature check. Allowed list not configured.

**Why it matters:** Raw GitHub content is listed as an unexpected-destination shape in inventory.md. The content is vulnerability data, not code, so it is not CWE-494. A change upstream can only blind or skew the dependency audit. The legacy raw.github.com host also depends on a redirect to raw.githubusercontent.com. This is not covert, so no malicious-code note.

**Fix:** Pin the retire.js repository URLs to a commit on raw.githubusercontent.com, or use the repository bundled with a pinned retire version.

Merged from: ext-008

### [ext-015] Every page loads a live-reload script over plain HTTP from port 35729, and development is the default environment

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | likely |
| CWE | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) |
| Location | `config/env/development.js:11` |
| Hunter | external-calls |

**Evidence:** src='http://' + host + ':35729/livereload.js', with no Subresource Integrity, over HTTP. Selected whenever NODE_ENV is unset (config/config.js:6), including the docker-compose deployment.

**Data-flow path:**

   1. `config/config.js:6` (source): finalEnv = process.env.NODE_ENV \|\| 'development'
   2. `docker-compose.yml:7` (step): NODE_ENV: left empty, so compose runs the development config
   3. `config/env/development.js:11` (step): remote script injected into environmentalScripts
   4. `app/views/layout.html:126` (sink): rendered into every page

**Why it matters:** Whoever controls port 35729 on the serving host, or a network attacker (the script is plain HTTP), can run JavaScript in every user's session. In production nothing should listen there, so the load just fails. The risk is the dev-only include being live in default deployments. Heroku sets NODE_ENV=production through app.json, which removes it. Assumption: no livereload server runs in deployed environments. Low severity, not covert, so no malicious-code note.

**Fix:** Default NODE_ENV to production in config/config.js and inject the livereload script only when development is set explicitly.

Merged from: ext-015

### [ext-005] MongoDB connection strings set no TLS and no authentication

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | likely |
| CWE | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) |
| Location | `docker-compose.yml:8` |
| Hunter | external-calls |

**Evidence:** MONGODB_URI: mongodb://mongo:27017/RetireEasy (docker-compose.yml:8); mongo:4.4 service has no auth configured (docker-compose.yml:13-17). User records including credentials cross the connection in clear.

**Data-flow path:**

   1. `docker-compose.yml:8` (source): MONGODB_URI: mongodb://mongo:27017/RetireEasy, no tls=true, no user:pass
   2. `config/env/all.js:3` (step): fallback mongodb://localhost:27017/RetireEasy, also no TLS
   3. `server.js:30` (step): MongoClient.connect(db) passes no TLS options
   4. `artifacts/db-reset.js:63` (sink): same for the seed script

**Why it matters:** Under compose the traffic stays on the internal bridge network, and the default is loopback, which the knowledge file treats as internal. That keeps severity low. It rises to medium if an operator points MONGODB_URI at a remote host without tls=true, because nothing in the code adds TLS. Assumption: no TLS is applied outside the repository. The unauthenticated database is also reachable through the SSRF in ext-002.

**Fix:** Enable MongoDB authentication and TLS (credentials and tls=true in MONGODB_URI) for any non-local database.

Merged from: ext-005
