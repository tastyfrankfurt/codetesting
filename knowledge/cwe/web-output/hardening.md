# Web Output: Framework Hardening

Part of `index.md`. CWE-693 protection mechanism failure: browser and framework
protections a web app should switch on and did not. These are absences, not data flows,
so no flow reaches them and a flow-only hunter misses them (the NodeGoat blind run found
one header in five, `evaluation/nodegoat/score.md`). Run this checklist once per web app,
on the file that builds the app (the one that registers middleware and routes).

## Checklist

| # | Check | Bad when | Severity |
|---|-------|----------|----------|
| H1 | Security headers | No header middleware and no headers set: `X-Content-Type-Options: nosniff`, framing control, `Strict-Transport-Security` on HTTPS apps, a `Content-Security-Policy` | low each, medium together on an authenticated app |
| H2 | Framework banner | `X-Powered-By` or `Server` version left on | info |
| H3 | Middleware order | Static files, health checks or public routes registered after session, auth or CSRF middleware wastes sessions; auth or CSRF registered after the routes it should guard leaves them open (the second is a real gap, report under 352 or 862) | info to medium |
| H4 | Session cookie name | Framework default name (`connect.sid`, `JSESSIONID`, `PHPSESSID`, `ASP.NET_SessionId`, `sessionid`) fingerprints the stack | info |
| H5 | Session cookie flags | Pointer: see `cookies.md` (`Secure`, `HttpOnly`, `SameSite`, `maxAge`) | per `cookies.md` |
| H6 | Body and upload limits | Parser limits raised far above need or removed | low (resource-and-errors owns exhaustion) |
| H7 | Debug mode in shipped config | Debug pages, verbose errors, auto-reload on by default | low (info-exposure owns 209) |
| H8 | Template autoescape | Escaping switched off globally (`autoescape: false`). Pointer: report under `xss.md` | per `xss.md` |

## Per framework

| Language | Framework | Where to look, and the hardened form |
|----------|-----------|--------------------------------------|
| JS/TS | Express, Koa, Fastify, Next | `helmet()` (or `@fastify/helmet`, `koa-helmet`), `app.disable("x-powered-by")`, `express.static` before `session()`, `csurf` or a token check before state-changing routes, `express-session` `name:` |
| Python | Django | `SecurityMiddleware`, `XFrameOptionsMiddleware`, `CsrfViewMiddleware` in `MIDDLEWARE` in order, `SECURE_HSTS_SECONDS`, `SECURE_CONTENT_TYPE_NOSNIFF`, `DEBUG = False`, `SESSION_COOKIE_NAME` |
| Python | Flask, FastAPI | `flask-talisman` or `secure` headers, `app.run(debug=True)` absent, Starlette `TrustedHostMiddleware`, `SessionMiddleware(session_cookie=...)` |
| Java | Spring | Spring Security `headers()` left at defaults (do not `.disable()`), `csrf()` not disabled for browser apps, `server.servlet.session.cookie.name`, `server.error.include-stacktrace=never` |
| C# | ASP.NET Core | `UseHsts`, `UseHttpsRedirection`, header middleware (`NWebsec` or custom), `UseStaticFiles` before `UseAuthentication`, `AddAntiforgery`, `Cookie.Name` |
| Go | net/http, Gin, Echo, Fiber | A middleware setting the headers (`unrolled/secure`, Echo `middleware.Secure`), `gin.ReleaseMode`, `gorilla/csrf` around state-changing routes |
| Rust | axum, actix-web, Rocket | `tower_http::set_header` layers, actix `DefaultHeaders`, Rocket `Shield` (on by default, check it is not removed), layer order around session and CSRF layers |
| C/C++ | Embedded servers | Header strings written by hand; usually none of the above. Report H1 only for apps serving authenticated pages |

## False Positive Traps

- A reverse proxy, CDN or platform may add headers. Look for proxy config in the repo
  (`nginx.conf`, ingress annotations, `vercel.json`); if none, say headers may be set
  outside the repo and keep the severity low.
- An API that serves only JSON to non-browser clients needs nosniff and HSTS, not CSP or
  framing control.
- Commented-out hardening code is still absent. Report what runs, not what is written.
- One finding per check, not per route. Cite the app setup line (or the line where the
  middleware should go) and list the missing items in the description.
