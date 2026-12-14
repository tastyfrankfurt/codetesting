# Web Output

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Untrusted data written into a web response that a browser interprets: cross-site
scripting in the page body, attributes, scripts and error pages (CWE-79, 80, 81, 83),
open redirect (601), cookies sent without `Secure` or `HttpOnly` or kept too long with a
secret in them (614, 1004, 539), and response headers that loosen browser protections
(942 permissive CORS, 1021 framing), output encoding that does not fit its context (116),
and missing framework protections such as security headers and middleware order (693).
Header splitting (113) is owned by injection and
referenced here. Record keys taken from the request (566, 639) belong to access-control.

## Sources

`http-input` (parameters, path segments, headers, cookies, uploaded file names, JSON
bodies), `db-read` and `file-read` for stored XSS when another entry point writes the
value from user input, and `network-read` when the response echoes an upstream service.
Juliet's good source is a fixed string such as `"foo"`; for 601 a fixed relative path.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `xss.md` | 79, 80, 81, 83, 116 | http-response, template-render | Output contexts, encoders, autoescape and its bypasses, DOM sinks |
| `redirect.md` | 601 | http-response | Redirect targets chosen by input |
| `cookies.md` | 614, 1004, 539 | http-response | Cookie flags, lifetime, secrets in persistent cookies |
| `headers.md` | 942, 1021 | http-response | CORS, framing and content-type headers |
| `hardening.md` | 693 | none (app setup sweep) | Header middleware, framework banner, middleware order, cookie name, debug mode. Load for every web app |
| `../injection/format-and-splitting.md` | 113 | http-response | CR and LF in headers and cookies. Owned by injection |

## Rules across sub-files

- The output context decides the guard. Name the context in every finding: HTML body,
  quoted attribute, unquoted attribute, URL attribute, script block, style, or header.
- Input validation (length, trimming, a blocklist of `<script>`) is not an XSS guard.
- A response with `Content-Type: application/json` or `text/plain` and
  `X-Content-Type-Options: nosniff` is not an HTML context.
- A cookie with a plaintext password (315) is owned by crypto-and-secrets. Note it there.

## Juliet Cases Studied

Java only: CWE80_XSS (`getParameter_Servlet`, `getCookies_Servlet`, `getQueryString_
Servlet`, `connect_tcp`, `database`, `Environment`, `PropertiesFile` sources into
`response.getWriter().println("<br>bad() - Parameter name has value " + data)`),
CWE81_XSS_Error_Message (data into `response.sendError(404, data)`), CWE83_XSS_Attribute
(data into an `<img src="...">` attribute), CWE601_Open_Redirect (data into
`response.sendRedirect`), CWE614_Sensitive_Cookie_Without_Secure (a cookie added without
`setSecure(true)`), CWE539_Information_Exposure_Through_Persistent_Cookies (`setMaxAge`
far in the future). Juliet's B2G for 80, 81 and 83 replaces `<` and `>` or HTML-encodes
before output. CWE-79 itself, 1004, 942 and 1021 have no Juliet cases and come from CWE
guidance and framework documentation. Read as text for shape only.
