_Part of retireeasy-report.md, section: Findings_

### [web-018] Memos from all users rendered with marked 0.3.5, whose sanitize option can be bypassed

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | medium |
| Status | likely |
| CWE | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) |
| Location | `app/views/memos.html:31` |
| Hunter | web-output |

**Evidence:** {{ marked(doc.memo) }} with marked.setOptions({ sanitize: true }) (server.js:126-128) and "marked": "0.3.5" (package.json)

**Data-flow path (flow-30):**

   1. `app/routes/memos.js:25` (source): getAllMemos returns memos from every user
   2. `app/routes/memos.js:27` (step): res.render memos
   3. `app/views/memos.html:31` (sink): {{ marked(doc.memo) }} rendered as raw HTML
      Sanitisers on path: encode: marked.setOptions({ sanitize: true }) (marked 0.3.5)

**Why it matters:** Any logged-in user stores a memo (memos.js:13, memos-dao.js:18-23), and every user's /memos page renders every memo (memos.js:25-31) through marked() at memos.html:31. The output is HTML by design and autoescape is off, so marked's sanitize option is the only guard. marked 0.3.5 is known to let link URLs through when the scheme is written with HTML entities, e.g. [x](javascript&#58;alert(1)), which becomes &lt;a href="javascript:..."&gt; (the advisory fixed in 0.3.6, a URL attribute context). sanitize is also deprecated and was never a full HTML sanitiser. Stored and cross-user. Confidence is medium because it relies on the documented library flaw rather than code in the repository. Pair check: bad. G2B ruled out: memo text is req.body.memo stored at memos-dao.js:18 and read back for all users at memos.js:25. B2G ruled out: san-14 (marked sanitize, server.js:127) does not suit a URL attribute in this version, there is no DOMPurify-style sanitiser, and autoescape is off (server.js:137).

**Fix:** Upgrade marked to a supported release and sanitize its HTML output with a real sanitizer (DOMPurify or sanitize-html) before rendering with |safe.

Merged from: web-018

### [acc-003] GET /allocations/:userId returns any user's allocations by the URL id with no ownership check

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) |
| Location | `app/routes/allocations.js:18` |
| Hunter | access-control |

**Evidence:** allocations.js:18 const { userId } = req.params; allocations-dao.js:82 { userId: parsedUserId } / :78 $where `this.userId == ${parsedUserId} ...`; allocationsCol.find(searchCriteria()) at :86, and user names joined via getUserById at :94

**Data-flow path (flow-12):**

   1. `app/routes/index.js:63` (source): app.get('/allocations/:userId', isLoggedIn, ...)
   2. `app/routes/allocations.js:18` (step): const { userId } = req.params
   3. `app/routes/allocations.js:23` (step): getByUserIdAndThreshold(userId, threshold, ...)
   4. `app/data/allocations-dao.js:58` (step): parsedUserId = parseInt(userId) - type only
   5. `app/data/allocations-dao.js:78` (sink): $where 'this.userId == parsedUserId' or {userId: parsedUserId} at :82; run by find at :86
      Sanitisers on path: type-convert: const parsedUserId = parseInt(userId);

**Why it matters:** The record key comes from the URL path, not req.session.userId, and neither the route nor the DAO compares it with the session user. Any logged-in user can request /allocations/&lt;other id&gt; and receive that user's stock/fund/bond allocation plus userName, firstName and lastName (allocations-dao.js:97-99). Sibling comparison: /contributions (contributions.js:15) and /profile (profile.js:15) key their lookups on req.session.userId; /allocations alone takes the id from the request. Both the threshold branch (:78) and the default branch (:82) are keyed only by the request id. Every hop re-read. Pair check: bad. G2B ruled out: userId comes from req.params at app/routes/allocations.js:18, attacker-chosen. B2G ruled out: parseInt at app/data/allocations-dao.js:58 is a type conversion, not an ownership check, and the query at :78/:82 does not include the session user.

**Fix:** Key the allocations lookup on req.session.userId (or reject requests where req.params.userId differs from the session user unless the caller is an admin).

Merged from: acc-003

### [auth-003] No CSRF protection on cookie-authenticated state-changing routes (csurf installed but never used)

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-352](https://cwe.mitre.org/data/definitions/352.html) |
| Location | `app/routes/index.js:48` |
| Hunter | auth-and-secrets |

**Evidence:** package.json:11 "csurf": "^1.8.3" but no require("csurf") anywhere; templates carry &lt;input type="hidden" name="_csrf" value="{{csrftoken}}"&gt; (login.html:117, profile.html:73, signup.html:104) with nothing checking it.

**Data-flow path:**

   1. `server.js:78` (source): cookie session, no sameSite option, no csurf middleware
   2. `app/routes/index.js:48` (step): POST /profile (also :52 /contributions, :56 /benefits, :67 /memos, GET /logout at :41)
   3. `app/views/profile.html:73` (sink): _csrf hidden field rendered from csrftoken that no handler sets

**Why it matters:** All authenticated routes trust only the session cookie (isLoggedInMiddleware, session.js:36). POST /profile changes bank account and routing numbers, POST /contributions and POST /benefits change financial settings, POST /memos writes content, and GET /logout ends the session on a GET. No CSRF token is issued or verified and the session cookie sets no SameSite attribute (server.js:78-102). Browsers that default cookies to SameSite=Lax reduce the cross-site POST risk but this is not configured by the app and does not cover GET /logout. Pair check: bad. G2B ruled out: these are cookie-authenticated routes, not header-token APIs (session.js:36). B2G ruled out: csurf is a dependency but never mounted in server.js or app/routes/index.js, and no handler compares _csrf.

**Fix:** Wire csurf (already in package.json) or an equivalent token middleware on all state-changing routes, pass csrftoken to the templates, set sameSite: 'lax' on the session cookie, and make logout a POST.

Merged from: auth-003

### [web-002] /learn redirects to any URL from the url query parameter

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) |
| Location | `app/routes/index.js:72` |
| Hunter | web-output |

**Evidence:** app.get("/learn", isLoggedIn, (req, res) =&gt; { return res.redirect(req.query.url); });

**Data-flow path (flow-6):**

   1. `app/routes/index.js:72` (source): req.query.url passed directly to res.redirect

**Why it matters:** req.query.url goes straight into res.redirect at index.js:72 with no allowlist, parsed host check or fixed map. The menu link at layout.html:62 trains users to trust /learn?url=..., so /learn?url=https://evil.example/login is a credible phishing link on the app's own domain. Only logged-in users are redirected (isLoggedIn at index.js:70); others are sent to /login, which narrows but does not remove the attack. Express percent-encodes the Location value (encodeurl), so CR/LF header splitting (CWE-113) does not apply. Pair check: bad. G2B ruled out: req.query.url is request input at index.js:72; the only literal use is the menu link at layout.html:62, which an attacker does not have to use. B2G ruled out: no check of any kind sits between the parameter and res.redirect at index.js:72.

**Fix:** Redirect only to an allowlist of known learning-resource URLs (or a fixed id-to-URL map) instead of req.query.url.

Merged from: web-002

### [auth-001] Login keeps the pre-login session id (no regenerate)

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | high |
| Status | likely |
| CWE | [CWE-384](https://cwe.mitre.org/data/definitions/384.html) |
| Location | `app/routes/session.js:116` |
| Hunter | auth-and-secrets |

**Evidence:** session.js:116 req.session.userId = user._id; with no req.session.regenerate, while signup at session.js:234 does regenerate. server.js:84 saveUninitialized: true issues a session cookie before login.

**Data-flow path (flow-19):**

   1. `app/routes/session.js:57` (source): userName, password from req.body
   2. `app/data/user-dao.js:91` (step): findOne by userName, password compared in validateUserDoc
   3. `app/routes/session.js:116` (sink): req.session.userId = user._id on the existing session

**Why it matters:** express-session (server.js:78) hands every visitor a session id before login because saveUninitialized is true (server.js:84). handleLoginRequest marks that same session as authenticated at session.js:116 without calling req.session.regenerate, so an id planted on the victim before login (sibling subdomain cookie, or an id the attacker signs with the known default secret, see auth-002) becomes an authenticated session the attacker already holds. Signup does rotate (session.js:234), so login is the weaker path. I read every hop myself, so confidence is set above the map's medium. Pair check: bad. G2B ruled out: the session id comes from the client cookie and the identity from req.body at session.js:57, both client-controlled. B2G ruled out: no regenerate, no destroy and no new session on the login path between session.js:58 and session.js:116, and express-session does not rotate ids by itself.

**Fix:** Call req.session.regenerate() in handleLoginRequest before setting req.session.userId, as signup already does at session.js:234.

Merged from: auth-001
