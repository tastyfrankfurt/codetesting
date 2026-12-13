# Answer key: OWASP NodeGoat

Upstream: https://github.com/OWASP/NodeGoat at commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`.
Built before the run from the files the pipeline was not allowed to see. Line numbers are
upstream lines; the blind copy keeps every line in place, so they match it too.

## Excluded files (where the answers live)

| Path | Why it was hidden |
|------|-------------------|
| `app/views/tutorial/*.html` (a1 to a10, redos, ssrf, layout) | The tutorial: one page per vulnerability, with attack steps and the vulnerable source |
| `README.md` | Calls the app vulnerable to the OWASP Top 10 and links the tutorial |
| `app/assets/js/tour/redirects-steps.js` | Guided tour step titled "A10 Redirects" |
| `test/` (e2e specs, `test/security/profile-test.js`) | Specs and a ZAP security test that walk through the vulnerable pages |
| `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.github/`, `.travis.yml` | Project docs and CI, not app code |
| Every comment in first-party `.js` and `.html` | Comments such as `// Fix for A1 - 2 NoSQL Injection` and commented-out fixes (helmet, csurf, bcrypt, regenerate) |
| Branding: name, page titles, `package.json` and `app.json` descriptions, login blurb | Said "Insecure App" and "vulnerable to the OWASP Top 10"; the app was renamed RetireEasy |
| Tutorial route page names in `app/routes/tutorial.js` | Names such as "redos" and "ssrf" were renamed p1 to p12 |

`evaluation/nodegoat/prepare.sh` rebuilds the blind copy exactly.

## Documented vulnerabilities

Each row is a vulnerability the tutorial pages or the code comments name.

| Id | Vulnerability | CWE | Upstream location | Named by |
|----|---------------|-----|-------------------|----------|
| K01 | Server-side JS injection: `eval` of contribution fields | CWE-95 | `app/routes/contributions.js:32-34` | tutorial A1, comment |
| K02 | NoSQL injection: `threshold` in a `$where` string | CWE-943 | `app/data/allocations-dao.js:78` | tutorial A1, comment |
| K03 | Log injection (CRLF) of the login user name | CWE-117 | `app/routes/session.js:64` | comment |
| K04 | Passwords stored and compared in plaintext | CWE-256 | `app/data/user-dao.js:25,61` | tutorial A2, comment |
| K05 | User name enumeration through distinct login errors | CWE-204 | `app/routes/session.js:85,94` | comment |
| K06 | Session fixation: no regenerate on login | CWE-384 | `app/routes/session.js:116` | comment |
| K07 | Weak password policy | CWE-521 | `app/routes/session.js:144` | comment |
| K08 | Session cookie settings: no Secure, no maxAge, default name | CWE-614 | `server.js:78-102` | tutorial A3/A5, comment |
| K09 | Template autoescape disabled (XSS) | CWE-79 | `server.js:137` | tutorial A3, comment |
| K10 | XSS: value placed in an `href` (URL context) | CWE-79 | `app/views/profile.html:78`, `app/routes/profile.js:28` | comment |
| K11 | IDOR: allocations `userId` taken from the URL | CWE-639 | `app/routes/allocations.js:18` | tutorial A4, comment |
| K12 | Security headers off (helmet block, x-powered-by, nosniff, HSTS, CSP) | CWE-693 | `server.js:38-65` | tutorial A5, comment |
| K13 | SSN and date of birth stored unencrypted | CWE-312 | `app/data/profile-dao.js:62,65` | tutorial A6, comment |
| K14 | Cleartext HTTP server | CWE-319 | `server.js:145` | tutorial A6, comment |
| K15 | Missing function-level access control on `/benefits` | CWE-862 | `app/routes/index.js:55-56` | tutorial A7, comment |
| K16 | No CSRF protection | CWE-352 | `server.js:104-113` | tutorial A8, comment |
| K17 | Vulnerable dependency: marked 0.3.5, XSS in memos | CWE-1104 | `package.json:16`, `app/views/memos.html:31` | tutorial A9, package.json |
| K18 | Open redirect on `/learn` | CWE-601 | `app/routes/index.js:72` | tutorial A10, comment |
| K19 | ReDoS in the bank routing regex | CWE-1333 | `app/routes/profile.js:59` | tutorial ReDoS, comment |
| K20 | SSRF: `url + symbol` fetched with needle | CWE-918 | `app/routes/research.js:15-16` | tutorial SSRF |
| K21 | Static assets served after the session middleware | CWE-16 | `server.js:121` | comment (TODO) |

## Scoring rule

A finding matches a key row when it names the same weakness at the same place (same file,
within a few lines, or the root-cause line the key names). A related CWE counts if the
weakness is the same (CWE-1333 for ReDoS whatever the hunter called the sink). A finding
that only covers part of a row scores half. Findings outside the key were re-read by hand
and sorted into real extra issues, inventory items, run artifacts and false positives.
