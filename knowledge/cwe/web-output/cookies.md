# Web Output: Cookies

Part of `index.md`. CWE-614 sensitive cookie without `Secure`, 1004 without `HttpOnly`,
539 sensitive data kept in a persistent cookie. Cookie flags for session tokens are
referenced from here by any family that issues sessions.

## Sinks

| Language | Cookie setters | Flag names |
|----------|----------------|------------|
| Java | `new Cookie(n, v)` then `response.addCookie`, `ResponseCookie.from` | `setSecure(true)`, `setHttpOnly(true)`, `setMaxAge`, servlet `session-config` |
| C# | `Response.Cookies.Append(n, v, options)`, `HttpCookie` | `Secure`, `HttpOnly`, `SameSite`, `Expires`, `CookieAuthenticationOptions.Cookie` |
| Python | `response.set_cookie(...)`, Django `SESSION_COOKIE_*` settings, Flask `SESSION_COOKIE_*` | `secure=`, `httponly=`, `samesite=`, `max_age=`, `expires=` |
| JS/TS | `res.cookie(n, v, opts)`, `express-session` `cookie: {}`, `document.cookie = ...` | `secure`, `httpOnly`, `sameSite`, `maxAge`. `document.cookie` can never set `HttpOnly` |
| Go | `http.SetCookie(w, &http.Cookie{...})`, `gorilla/sessions` `Options` | `Secure`, `HttpOnly`, `SameSite`, `MaxAge`, `Expires` |
| C/C++ | CGI `Set-Cookie:` header strings | Literal attributes in the header |
| Rust | `Cookie::build(...)`, `cookie::CookieBuilder`, `actix_session`, `tower_sessions` | `.secure(true)`, `.http_only(true)`, `.same_site(...)`, `.max_age(...)` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Flags set | `Secure` and `HttpOnly` on every cookie that carries a session, token or personal data; `SameSite=Lax` or `Strict` unless a cross-site flow needs `None` |
| Framework default | Some frameworks set `HttpOnly` on session cookies by default. Check the version and that config does not turn it off |
| Session lifetime | Session cookies with no `Max-Age` or `Expires`, or a short server-enforced expiry |
| No secret in value | The cookie holds an opaque id; data stays server-side or is signed and encrypted |

## Unsafe Shapes

1. **Missing `Secure`.** A session or token cookie added without the flag. Juliet bad
   for 614: `addCookie` without `setSecure(true)`. Pattern: `direct`.
2. **Missing `HttpOnly`.** Session cookie readable by script, which turns any XSS into
   session theft. Rate with the XSS findings in mind.
3. **Persistent secret.** `setMaxAge` of months or years on a cookie that holds a token
   or personal data. Juliet CWE-539.
4. **Config turns it off.** `SESSION_COOKIE_SECURE = False`, `cookie: { secure: false }`
   in production config, `HttpOnly = false` in `web.config`.

## Safe Shapes

- goodG2B: the cookie holds a non-sensitive preference (theme, language).
- goodB2G: Juliet calls `setSecure(true)` before `addCookie`; real code sets all flags
  in one cookie options object or in framework-wide session config.

## False Positive Traps

- Cookies set only for local development config (`DEBUG` settings files) are `info`.
- A non-sensitive cookie without flags is not a finding. Decide sensitivity first.
- A TLS-terminating proxy does not add `Secure` to cookies. Do not assume it.
- A plaintext password in a cookie is CWE-315, owned by crypto-and-secrets.
