_Part of retireeasy-report.md, section: External call inventory_

### [ext-012] Dev dependency installed from a mutable GitHub branch tarball, pinned only by a SHA-1 hash

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | medium |
| Status | confirmed |
| CWE | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) |
| Location | `package.json:51` |
| Hunter | external-calls |

**Evidence:** "grunt-if": "https://github.com/binarymist/grunt-if/tarball/master"; package-lock.json:4408 "integrity": "sha1-q6pNYV5CzE3rKC+iGJnStzdIPzk="

**Why it matters:** The dependency follows a moving branch of a personal GitHub repository rather than a versioned registry release. With the lockfile, npm checks a SHA-1 hash, which is a weak pin. Any install that regenerates or ignores the lock (`npm install` after a range change, or `npm update`) takes whatever master holds then and loads it into Grunt (Gruntfile.js:152). It is dev-only and not in the production image (Dockerfile:5 uses --production), so severity is low.

**Fix:** Depend on a published registry version of grunt-if, or a commit-SHA tarball URL with an sha512 integrity entry.

Merged from: ext-012

### [ext-013] Outbound HTTPS call to the npm registry during the Docker image build

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | n/a |
| Location | `Dockerfile:5` |
| Hunter | external-calls |

**Evidence:** RUN npm install --production --no-cache after COPY package*.json (Dockerfile:4). Destination: registry.npmjs.org, the lockfile v2 resolved URLs, all https with sha512 integrity for registry packages. Base image node:12-alpine is pulled from Docker Hub at Dockerfile:1 and :7, tag only with no digest, and Node 12 is end of life. Data sent: none found. Allowed list not configured.

**Why it matters:** Inventory item for map node ext-8. A package manager fetching declared, locked dependencies is expected under download-exec.md, so no separate CWE-494 finding. `npm ci` would enforce the lock more strictly than `npm install`. Pinning the base image by digest and moving off EOL Node is a hardening note.

**Fix:** No fix guidance recorded yet.

Merged from: ext-013

### [ext-009] Outbound HTTPS call to the npm registry: runtime install of chromedriver@^2.21.2

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | n/a |
| Location | `Gruntfile.js:111` |
| Hunter | external-calls |

**Evidence:** ifFalse: ["npm-install:chromedriver@^2.21.2", "mochaTest:security"], run by the testsecurity task (Gruntfile.js:187) when require.resolve('chromedriver') fails. Destination: the configured npm registry (registry.npmjs.org by default). Data sent: none found beyond package requests. Allowed list not configured.

**Why it matters:** Inventory item for map node ext-6. Dev and test tooling only. The risky part is ext-010.

**Fix:** No fix guidance recorded yet.

Merged from: ext-009

### [ext-001] Outbound HTTP(S) call to a destination taken from the request (default https://finance.yahoo.com/quote/)

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | n/a |
| Location | `app/routes/research.js:16` |
| Hunter | external-calls |

**Evidence:** needle.get(url, ...) with const url = req.query.url + req.query.symbol (research.js:15). Destination: computed at runtime from the query string; the default the UI sends is https://finance.yahoo.com/quote/ (research.html:17). Data sent: the user-supplied stock symbol in the URL path, a GET with needle's default headers. Response body is written back to the browser as text/html (research.js:25). Allowed list not configured.

**Data-flow path (flow-7):**

   1. `app/views/research.html:17` (source): hidden form field url=https://finance.yahoo.com/quote/ (client-side default only)
   2. `app/routes/research.js:14` (step): req.query.symbol gates the fetch
   3. `app/routes/research.js:15` (step): url = req.query.url + req.query.symbol
   4. `app/routes/research.js:16` (sink): needle.get(url, ...)

**Why it matters:** Inventory item for map node ext-1 (flows flow-7 and flow-8) and the default destination literal ext-12. The external-call-finder scan reported no `calls` entries; it found the default URL only as a literal. The risky part is raised separately as ext-002 (SSRF).

**Fix:** No fix guidance recorded yet.

Merged from: ext-001

### [ext-004] Outbound MongoDB wire-protocol call to MONGODB_URI or mongodb://localhost:27017/RetireEasy from the seed script

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | n/a |
| Location | `artifacts/db-reset.js:63` |
| Hunter | external-calls |

**Evidence:** MongoClient.connect(db, ...) to the same destination as ext-003. Data sent: seed records including user accounts with plaintext passwords (for example the admin user, password Admin_123 at artifacts/db-reset.js:18). Runs at deploy time: app.json postdeploy and the docker-compose command (docker-compose.yml:9). Allowed list not configured.

**Data-flow path (flow-39):**

   1. `config/env/all.js:3` (source): db from MONGODB_URI or loopback default
   2. `config/config.js:10` (step): merged into config
   3. `artifacts/db-reset.js:10` (step): const { db } = require('../config/config')
   4. `artifacts/db-reset.js:63` (sink): MongoClient.connect(db, ...)

**Why it matters:** Inventory item for map node ext-3. The script ships and runs on every compose start and Heroku deploy.

**Fix:** No fix guidance recorded yet.

Merged from: ext-004

### [ext-014] Outbound HTTP call (browser) to http://&lt;page host&gt;:35729/livereload.js

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | n/a |
| Location | `config/env/development.js:11` |
| Hunter | external-calls |

**Evidence:** `&lt;script&gt;document.write("&lt;script src='http://" + (location.host \|\| "localhost").split(":")[0] + ":35729/livereload.js'&gt;&lt;/" + "script&gt;");&lt;/script&gt;`. Destination: the page's own host on port 35729, plain HTTP. Data sent: none beyond the browser's GET and its headers. Allowed list not configured.

**Data-flow path:**

   1. `config/env/development.js:11` (source): script tag that document.writes a &lt;script src='http://'+host+':35729/livereload.js'&gt;
   2. `config/config.js:6` (step): NODE_ENV defaults to 'development'
   3. `app/routes/research.js:32` (step): environmentalScripts passed to every view (same in session.js, profile.js and others)
   4. `app/views/layout.html:126` (sink): {{script}} emitted unescaped into every page

**Why it matters:** Inventory item for map node ext-9. The browser makes this call, not the server, but the server injects it into every page.

**Fix:** No fix guidance recorded yet.

Merged from: ext-014
