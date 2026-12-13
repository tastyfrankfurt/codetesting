# Web Output: Open Redirect

Part of `index.md`. CWE-601 URL redirection to an untrusted site.

## Sinks

| Language | Redirect sinks |
|----------|----------------|
| Java | `response.sendRedirect(data)`, `setHeader("Location", data)`, Spring `"redirect:" + data`, `RedirectView(data)` |
| C# | `Response.Redirect(data)`, `Redirect(data)`, `RedirectResult`, `LocalRedirect` is the safe form |
| Python | Flask `redirect(data)`, Django `HttpResponseRedirect(data)`, `redirect(data)` |
| JS/TS | Express `res.redirect(data)`, `res.location`, `window.location = data`, `location.href`, `location.assign`, `window.open(data)` |
| Go | `http.Redirect(w, r, data, code)`, `w.Header().Set("Location", data)` |
| C/C++ | CGI `printf("Location: %s", data)` |
| Rust | `Redirect::to(data)` (axum, actix `HttpResponse::Found().append_header`) |

Common sources: `next`, `return`, `returnUrl`, `redirect_uri`, `url`, `continue`, and
the `Referer` header.

## Sanitisers

| Guard | Notes |
|-------|-------|
| Fixed map | An id from the request picks one of a fixed set of URLs. Strongest |
| Parsed host allowlist | Parse with the platform URL parser, require scheme `https` and a host on the list |
| Same-site relative path | Path starts with a single `/`, not `//` or `/\`, and has no scheme. Framework helpers such as `url_has_allowed_host_and_scheme`, `Url.IsLocalUrl`, `LocalRedirect` |

## Unsafe Shapes

1. **Raw parameter.** `sendRedirect(request.getParameter("url"))`. Juliet bad. Patterns: all.
2. **Prefix check.** `if url.startswith("/")` passes `//evil.example` and `/\evil.example`.
3. **Substring check.** `"example.com" in url` passes `https://example.com.evil.net` and
   `https://evil.net/?example.com`.
4. **Parser mismatch.** Checked with a regex, then the browser parses differently
   (backslashes, `@` userinfo, tab and newline characters stripped by browsers).
5. **OAuth `redirect_uri`.** Matched by prefix instead of exact registration. Hands off
   tokens as well as users; rate higher.

## Safe Shapes

- goodG2B: a literal relative path.
- goodB2G: the target is looked up in a fixed map, or parsed and its host compared to
  an allowlist with exact match, before the redirect.

## False Positive Traps

- Redirects to a URL the server built from its own config are goodG2B.
- `LocalRedirect` and `url_has_allowed_host_and_scheme` are guards if their result is
  checked and the failure path does not redirect anyway.
- A redirect only to another path on the same app is not 601 even if the path is input,
  but path input reaching a file or a route may be another family's finding.
