_Part of retireeasy-report.md, section: External call inventory_

### [ext-011] Outbound HTTPS call to github.com: grunt-if tarball from the master branch

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | n/a |
| Location | `package.json:51` |
| Hunter | external-calls |

**Evidence:** "grunt-if": "https://github.com/binarymist/grunt-if/tarball/master" (package.json:51); lock entry package-lock.json:4406-4408 resolves the same URL with integrity sha1-q6pNYV5CzE3rKC+iGJnStzdIPzk=. Fetched at `npm install` (devDependency). Data sent: none found. Allowed list not configured.

**Why it matters:** Inventory item for map node ext-7. The scan also found this URL at package-lock.json:39, 4407 and 18926.

**Fix:** No fix guidance recorded yet.

Merged from: ext-011

### [ext-003] Outbound MongoDB wire-protocol call to MONGODB_URI or mongodb://localhost:27017/RetireEasy

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | confirmed |
| CWE | n/a |
| Location | `server.js:30` |
| Hunter | external-calls |

**Evidence:** MongoClient.connect(db, ...) with db from env MONGODB_URI, default mongodb://localhost:27017/RetireEasy (loopback); docker-compose sets mongodb://mongo:27017/RetireEasy (docker-compose.yml:8); app.json leaves it to the operator. Data sent: all application data, including user records with credentials, profiles, contributions and memos. No TLS options and no credentials in either default URI. Allowed list not configured.

**Data-flow path (flow-38):**

   1. `config/env/all.js:3` (source): db = process.env.MONGODB_URI \|\| 'mongodb://localhost:27017/RetireEasy'
   2. `config/config.js:10` (step): merged into config
   3. `server.js:17` (step): const { port, db, cookieSecret } = require('./config/config')
   4. `server.js:30` (sink): MongoClient.connect(db, ...)

**Why it matters:** Inventory item for map node ext-2. The destination comes from env or config, never from request input, so it is not SSRF. Transport concerns are raised in ext-005.

**Fix:** No fix guidance recorded yet.

Merged from: ext-003

### [ext-006] Outbound HTTPS call to raw.github.com (retire.js JS vulnerability repository)

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | medium |
| Status | confirmed |
| CWE | n/a |
| Location | `Gruntfile.js:136` |
| Hunter | external-calls |

**Evidence:** jsRepository: "https://raw.github.com/bekk/retire.js/master/repository/jsrepository.json", fetched by grunt-retire when the retire task runs (dev tooling; no registered task runs it, so only `grunt retire` does). Data sent: none found beyond a plain GET. Allowed list not configured.

**Why it matters:** Inventory item for map node ext-4. Assumption: grunt-retire fetches these URLs when the task runs. The plugin source is not in the target.

**Fix:** No fix guidance recorded yet.

Merged from: ext-006

### [ext-007] Outbound HTTPS call to raw.github.com (retire.js npm vulnerability repository)

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | medium |
| Status | confirmed |
| CWE | n/a |
| Location | `Gruntfile.js:137` |
| Hunter | external-calls |

**Evidence:** nodeRepository: "https://raw.github.com/bekk/retire.js/master/repository/npmrepository.json", fetched by grunt-retire. Data sent: none found beyond a plain GET. Allowed list not configured.

**Why it matters:** Inventory item for map node ext-5. Same assumption as ext-006.

**Fix:** No fix guidance recorded yet.

Merged from: ext-007

### [ext-016] Outbound HTTPS call at npm install time: cypress install script fetches its binary

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | low |
| Status | confirmed |
| CWE | n/a |
| Location | `package-lock.json:1736` |
| Hunter | external-calls |

**Evidence:** node_modules/cypress 3.3.1 "hasInstallScript": true (package-lock.json:1736), dev dependency. Other install scripts: fsevents (package-lock.json:3294, macOS optional) and nodemon (package-lock.json:7266). Destination: the vendor's download host, computed by the package and not visible in the target. Data sent: none found. Allowed list not configured.

**Why it matters:** Found by reading the lockfile, not by the map or the scan (scan install_hooks was empty, because the target has no install hooks of its own). Assumption: cypress's postinstall downloads the Cypress binary. The package source is not in the target. These are dev-only, are skipped by the production image (Dockerfile:5 --production), and are locked by sha512 integrity.

**Fix:** No fix guidance recorded yet.

Merged from: ext-016

## Needs human review

- [inj-008] NODE_ENV or grunt task argument concatenated into a shell command in the db-reset task (`Gruntfile.js:165`)
- [cry-007] RSA private key committed and shipped in the image (`artifacts/cert/server.key:1`)
- [inj-009] NODE_ENV selects which JavaScript file require() loads at startup (`config/config.js:8`)
