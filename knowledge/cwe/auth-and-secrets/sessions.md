# Authentication and Secrets: Sessions

Part of `index.md`. CWE-384 session fixation, 613 insufficient session expiration, 352
cross-site request forgery. Cookie flags are owned by `../web-output/cookies.md`.

## Sinks

The sink is where a session is created, renewed, trusted for a state change, or ended.

| Language | Session APIs and settings |
|----------|---------------------------|
| Java | `request.getSession()`, `changeSessionId()`, Spring Security `sessionFixation()`, `session-timeout`, `csrf().disable()` |
| C# | `HttpContext.Session`, cookie auth `ExpireTimeSpan`, `SlidingExpiration`, `[ValidateAntiForgeryToken]`, `[IgnoreAntiforgeryToken]` |
| Python | Django `login()` (rotates the key), `SESSION_COOKIE_AGE`, `@csrf_exempt`, `CSRF_TRUSTED_ORIGINS`; Flask `session`, `PERMANENT_SESSION_LIFETIME`, Flask-WTF `CSRFProtect`, `app.secret_key` |
| JS/TS | `express-session` (`req.session.regenerate`, `cookie.maxAge`, `secret`), `csurf` and its successors, `SameSite` defaults, NextAuth `session.maxAge` |
| Go | `gorilla/sessions` (`Options.MaxAge`, store key), `gorilla/csrf`, `nosurf` |
| C/C++ | Hand-written session tables in embedded web servers |
| Rust | `tower_sessions` (`with_expiry`, `cycle_id`), `actix_session`, `axum_csrf` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Rotate on login | A new session id on authentication and on privilege change; the old one is invalidated |
| Expiry | Idle and absolute timeouts enforced server-side; logout destroys the server-side session |
| CSRF defence | Synchroniser or double-submit token checked on every state-changing request, or `SameSite=Lax`/`Strict` cookies plus no state change on `GET` |
| Strong secret | Session signing secret from a vault or env, long and random, not a sample value |

## Unsafe Shapes

1. **Fixation.** The session id from before login is kept after login, or accepted from
   a URL parameter. Pattern: `direct`.
2. **No expiry.** Sessions or "remember me" tokens that never expire, or logout that only
   clears the client cookie while the server still accepts the id.
3. **CSRF off.** `@csrf_exempt`, `csrf().disable()`, `[IgnoreAntiforgeryToken]` on
   cookie-authenticated state-changing routes; state changes on `GET`.
4. **Weak signing secret.** `app.secret_key = "dev"`, `secret: "keyboard cat"`, a
   secret shared across environments. Anyone who knows it can forge sessions (1391).
   If it is also a literal in code, add a note for crypto-and-secrets.
5. **Session not bound to the user's state.** Password change or account disable leaves
   existing sessions valid.

## Safe Shapes

- goodG2B: the route does not use cookie sessions (bearer tokens sent in headers are
  not exposed to CSRF).
- goodB2G: the framework rotates the id on login, enforces expiry and checks CSRF tokens.

## False Positive Traps

- APIs authenticated only by `Authorization` headers do not need CSRF tokens.
- Django `login()` and Spring Security's default `changeSessionId` already prevent
  fixation; report only when code bypasses them.
- `SameSite=Lax` by default in modern browsers reduces CSRF but does not cover `GET`
  state changes or same-site subdomains.
