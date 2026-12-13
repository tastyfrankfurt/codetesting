# Web Output: Security Headers

Part of `index.md`. CWE-942 permissive cross-origin policy and 1021 missing framing
protection. Content-type confusion that makes a non-HTML response render as HTML is
covered here too, as it decides whether `xss.md` applies.

## Sinks

| Language | Where headers are set |
|----------|-----------------------|
| Java | `setHeader("Access-Control-Allow-Origin", ...)`, Spring `@CrossOrigin`, `CorsConfiguration`, Spring Security `headers().frameOptions()` |
| C# | `app.UseCors(builder => ...)`, `AllowAnyOrigin`, `SetIsOriginAllowed(_ => true)`, `AllowCredentials`, `X-Frame-Options` middleware |
| Python | `flask_cors.CORS(app, ...)`, `django-cors-headers` `CORS_ALLOW_ALL_ORIGINS`, `CORS_ALLOW_CREDENTIALS`, Django `X_FRAME_OPTIONS`, `@xframe_options_exempt` |
| JS/TS | `cors({ origin: true, credentials: true })`, `res.setHeader("Access-Control-Allow-Origin", req.headers.origin)`, `helmet()` options |
| Go | `w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))`, `rs/cors` `AllowOriginFunc` |
| C/C++ | Header strings in embedded servers |
| Rust | `tower_http::cors::CorsLayer::permissive()`, `very_permissive()`, `AllowOrigin::mirror_request()`, actix `Cors::permissive()` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Origin allowlist | Exact origin strings compared before echoing; never reflect `Origin` unchecked |
| No credentials with wildcards | `Access-Control-Allow-Origin: *` is only acceptable for public, unauthenticated data and without `Allow-Credentials` |
| Framing | `X-Frame-Options: DENY` or `SAMEORIGIN`, or CSP `frame-ancestors` |
| Content type | Explicit `Content-Type` plus `X-Content-Type-Options: nosniff` on user-supplied content |

## Unsafe Shapes

1. **Reflected origin with credentials.** The request `Origin` echoed back and
   `Allow-Credentials: true`. Any site can read authenticated responses. Pattern: `direct`.
2. **Weak origin match.** `origin.endswith("example.com")` passes `evilexample.com`;
   regex without anchors; `null` origin allowed.
3. **Frameable sensitive page.** Account or payment pages with no framing control.
4. **Uploaded file served inline.** User-uploaded HTML or SVG served from the app's own
   origin with a guessed or HTML content type.

## Safe Shapes

- goodG2B: a fixed origin list in config.
- goodB2G: the origin is compared to an allowlist by exact match before it is echoed,
  and credentials are allowed only for those origins.

## False Positive Traps

- `*` on a public, read-only, unauthenticated API is fine.
- Missing framing headers on pages with no state-changing actions are `info`.
- Headers may be set by a reverse proxy outside the repository. Say so rather than
  assert they are missing.
