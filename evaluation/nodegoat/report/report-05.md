_Part of retireeasy-report.md, section: Findings_

### [inj-005] Login userName from JSON body used as MongoDB filter value, allowing operator objects

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-943](https://cwe.mitre.org/data/definitions/943.html) |
| Location | `app/data/user-dao.js:91` |
| Hunter | injection |

**Evidence:** usersCol.findOne({ userName: userName }, validateUserDoc) with bodyParser.json() at server.js:71

**Data-flow path (flow-15):**

   1. `app/routes/session.js:57` (source): const { userName, password } = req.body
   2. `app/routes/session.js:58` (step): userDAO.validateLogin(userName, password, ...)
   3. `app/data/user-dao.js:57` (step): validateLogin
   4. `app/data/user-dao.js:91` (sink): usersCol.findOne({ userName: userName })

**Why it matters:** POST /login is unauthenticated (index.js:34). bodyParser.json() (server.js:71) lets userName be an object such as {"$regex":"^a"} or {"$ne":null}, which MongoDB reads as a query operator, not a literal. The password is checked separately with === against user.password (user-dao.js:61,75), so this is not a direct auth bypass: an object password never equals a stored string. Impact: (1) a username oracle, because the response differs between 'Invalid username' and 'Invalid password' (session.js:85 vs :94), so $regex prefixes can enumerate every username; (2) password guessing against whatever user {$ne:null} or a regex matches, without knowing the name; (3) a catastrophic $regex can load the DB. Rated medium for that reason; triage may raise it if passwords are weak (they are stored in plaintext and PASS_RE is only a 1-20 length check). CWE-943 (NoSQL injection) is used because the interpreter is the MongoDB query language, the NoSQL counterpart of CWE-89. Pair check: bad. G2B ruled out: userName is from req.body on an unauthenticated route (session.js:57). B2G ruled out: no typeof string check, cast, or mongo-sanitize on userName before user-dao.js:91.

**Fix:** Reject non-string userName (typeof check or String() cast) in handleLoginRequest before calling validateLogin.

Merged from: inj-005

### [inj-006] Signup userName object passes the length regex and reaches findOne as an operator

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-943](https://cwe.mitre.org/data/definitions/943.html) |
| Location | `app/data/user-dao.js:104` |
| Hunter | injection |

**Evidence:** USER_RE = /^.{1,20}$/ (session.js:140) then usersCol.findOne({ userName: userName })

**Data-flow path (flow-20):**

   1. `app/routes/session.js:198` (source): userName from req.body
   2. `app/routes/session.js:159` (step): USER_RE.test(userName) coerces an object to '[object Object]' (15 chars) and passes
   3. `app/routes/session.js:208` (step): userDAO.getUserByUserName(userName, ...)
   4. `app/data/user-dao.js:104` (sink): usersCol.findOne({ userName: userName })

**Why it matters:** POST /signup is unauthenticated (index.js:38). A JSON body with userName {"$regex":"^adm"} passes USER_RE because RegExp.test stringifies its argument, then becomes a MongoDB operator in getUserByUserName. The 'User name already in use' response (session.js:213) gives a username existence oracle, and a costly $regex can load the DB. An object userName that matches nothing would go on to addUser; the driver's key check on insert should reject nested $-prefixed keys, so persistent damage is unlikely (not confirmed against the mongodb 2.x driver). Same root cause as inj-005 (no string type check on userName), separate sink. CWE-943 is used as the MongoDB counterpart of CWE-89. Pair check: bad. G2B ruled out: userName is from req.body (session.js:198). B2G ruled out: san-15 at session.js:159 is a length regex that accepts the stringified object, not a type or operator guard.

**Fix:** Reject non-string userName and email in handleSignup before validateSignup and getUserByUserName.

Merged from: inj-006

### [inj-007] Unauthenticated login userName written raw to the console log

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-117](https://cwe.mitre.org/data/definitions/117.html) |
| Location | `app/routes/session.js:64` |
| Hunter | injection |

**Evidence:** console.log("Error: attempt to login with invalid user: ", userName);

**Data-flow path (flow-17):**

   1. `app/routes/session.js:57` (source): userName from req.body
   2. `app/routes/session.js:64` (sink): console.log('Error: attempt to login with invalid user: ', userName)

**Why it matters:** Any unauthenticated POST /login with an unknown userName logs it as-is. console.log prints string arguments raw, so CR/LF in userName (allowed by both urlencoded and JSON bodies) forges extra log lines, e.g. a fake 'Updated benefits' or login-success entry. Pair check: bad. G2B ruled out: userName is attacker-set req.body (session.js:57). B2G ruled out: no CR/LF stripping or structured logger before session.js:64.

**Fix:** Strip CR/LF from userName before logging, or log through a structured (JSON) logger.

Merged from: inj-007

### [auth-005] Login reveals whether a user name exists

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-204](https://cwe.mitre.org/data/definitions/204.html) |
| Location | `app/routes/session.js:85` |
| Hunter | auth-and-secrets |

**Evidence:** session.js:60-61 invalidUserNameErrorMessage = "Invalid username", invalidPasswordErrorMessage = "Invalid password"; the generic errorMessage at :59 is never used.

**Data-flow path:**

   1. `app/data/user-dao.js:86` (source): noSuchUser flag set when findOne returns no user
   2. `app/routes/session.js:85` (step): loginError: "Invalid username"
   3. `app/routes/session.js:94` (sink): loginError: "Invalid password"

**Why it matters:** The DAO flags unknown users (user-dao.js:86) separately from wrong passwords (user-dao.js:80) and the handler renders distinct messages for each (session.js:85 vs :94), so an attacker can list valid accounts, which pairs with the missing throttling (auth-006). Signup also answers 'User name already in use' (session.js:213). No gateway is shown in the repository, so the rating stays medium. Pair check: bad. G2B ruled out: userName is attacker-chosen from req.body at session.js:57. B2G ruled out: the uniform message at session.js:59 exists but is never used on either branch.

**Fix:** Return the single generic message 'Invalid username and/or password' (already defined at session.js:59) on both branches.

Merged from: auth-005

### [web-005] firstName rendered as an href, so javascript: URLs execute

| Field | Value |
|-------|-------|
| Severity | low |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-83](https://cwe.mitre.org/data/definitions/83.html) |
| Location | `app/views/profile.html:78` |
| Hunter | web-output |

**Evidence:** &lt;a href="{{firstNameSafeString}}"&gt;Google search this profile by name&lt;/a&gt;

**Data-flow path (flow-27):**

   1. `app/routes/profile.js:50` (source): req.body.firstName
   2. `app/routes/profile.js:64` (step): firstNameSafeString = firstName
   3. `app/routes/profile.js:65` (step): res.render profile
   4. `app/views/profile.html:78` (sink): href="{{firstNameSafeString}}" URL attribute

**Why it matters:** On the profile.js:65 failure branch, firstNameSafeString (a copy of req.body.firstName, profile.js:64) is the entire href at profile.html:78 (URL attribute context). firstName=javascript:alert(document.domain) runs when the victim clicks the link. Turning autoescape back on would not fix this because HTML encoding leaves the javascript: scheme intact; it needs a scheme allowlist. The POST can be forged cross-site because CSRF protection is not wired (csurf declared, never required). Pair check: bad. G2B ruled out: firstName is req.body at profile.js:50, copied unchanged at profile.js:64. B2G ruled out: no scheme allowlist; even an HTML encoder would not suit a URL attribute, and none is applied (server.js:137).

**Fix:** Build the search link server-side as 'https://www.google.com/search?q=' + encodeURIComponent(firstName) rather than using the name as the whole href.

Merged from: web-005
