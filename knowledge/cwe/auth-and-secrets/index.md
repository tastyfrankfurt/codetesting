# Authentication and Secrets

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive
Traps.

## Scope

How the program proves who a caller is, and the secrets that proof rests on. Improper
authentication and bypass by an alternate path (CWE-287, 288, 290), no limit on failed
attempts (307), a skippable second factor (308), weak, default or hard-wired credentials
accepted at login (521, 1391),
user enumeration (204), weak recovery and unverified credential changes (640, 620),
session fixation, expiry and CSRF (384, 613, 352), and tokens whose signature, expiry or
audience is not checked, or whose signing secret is weak (347, 345, 294), and single
sign-on callbacks that skip state, issuer or assertion checks (346, 303).

Where a session or token is missing on a route, access-control reports it
(`routes.md`). Where a secret is a literal in code or stored in plaintext,
crypto-and-secrets reports it (`secrets.md`). This family reports flaws in the
authentication mechanism itself, including a weak or default signing secret.

## Sources

Login, registration, password reset, MFA and token endpoints; session middleware and
config; JWT and API key verification code; `Authorization`, `Cookie` and `X-API-Key`
headers. Untrusted inputs are credentials, tokens, reset codes and identity headers
(`X-Forwarded-User`, `X-User-Id`) that the client controls.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `login.md` | 287, 288, 290, 307, 308, 521, 1391, 204, 620, 640 | credential-use | Login, credential checks, lockout, recovery and change flows |
| `sessions.md` | 384, 613, 352 | http-response | Session ids, rotation, expiry, logout and CSRF |
| `tokens.md` | 347, 345, 294 | credential-use | JWT and signed-token verification, API keys, replay |
| `sso.md` | 346, 303 | credential-use | OAuth 2.0, OIDC and SAML callbacks: state, PKCE, redirect_uri, ID token and assertion checks |
| `../crypto-and-secrets/secrets.md` | 259, 798, 256 | credential-use | Hard-coded and plaintext secrets. Owned by crypto-and-secrets |
| `../crypto-and-secrets/algorithms.md` | 759, 760 | crypto-call | Password hashing and salts. Owned by crypto-and-secrets |
| `../web-output/cookies.md` | 614, 1004 | http-response | Session cookie flags. Owned by web-output |
| `../access-control/routes.md` | 306 | none | Routes with no authentication at all. Owned by access-control |
| `../malicious-code/backdoors.md` | 510 | credential-use | Magic passwords and hidden bypasses. Owned by malicious-code |

## Rules across sub-files

- Trace every way in. List login, API key, token, SSO callback, password reset,
  "remember me" and service-to-service paths; a flaw on any one bypasses the rest.
- Compare the strict path with the others: MFA on web login but not on the API, lockout
  on the form but not on the token endpoint.
- Default credentials or a weak signing secret in shipped config are findings even when
  the docs say to change them, rated by how the product is deployed.

## Juliet Cases Studied

Juliet touches this family only lightly: CWE256, 259 and 321 (owned by
crypto-and-secrets), CWE620_Unverified_Password_Change (C), CWE523_Unprotected_Cred_
Transport (J, crypto-and-secrets) and CWE614 (J, web-output). Login, session and token
shapes come from CWE guidance, the OWASP Authentication, Session Management and JWT
cheat sheets, the OAuth 2.0 Security Best Current Practice (RFC 9700), and framework
documentation, written in Juliet's bad, goodG2B and goodB2G form. Worked twins in seven
languages: `skills/dataflow-mapper/examples/relay-app/`. Read as text for shape only.
