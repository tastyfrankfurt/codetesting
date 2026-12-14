# Information Exposure: Channels

Part of `index.md`. CWE-200 exposure to an unauthorised actor, 359 private personal
information, 538 sensitive files in a folder the server publishes, 598 secrets in GET
query strings, and 615 sensitive comments in shipped code. Covers the routes by which data leaves that are not errors, logs or memory.

## Sinks

| Language | Typical sinks |
|----------|---------------|
| Java | `getWriter` or `@ResponseBody` returning an entity with password or token fields, JSP comments `<!-- -->` holding secrets, `URL` built with `?password=` |
| C# | Controllers returning EF entities directly, `JsonSerializer` of whole user objects, `HttpClient.GetAsync($"...?key={key}")` |
| Python | `jsonify(user.__dict__)`, Django `values()` or DRF serializers with `fields = "__all__"`, `requests.get(url, params={"token": t})` |
| JS/TS | `res.json(user)` with Mongoose documents, source maps and comments in shipped bundles, secrets in client-side `process.env.*` or `NEXT_PUBLIC_*`, `fetch(url + "?apikey=" + k)` |
| Go | `json.NewEncoder(w).Encode(user)` with exported secret fields and no `json:"-"` |
| C/C++ | Structs written whole to a socket, including padding and uninitialised fields |
| Rust | `serde::Serialize` derived on a type with secret fields and no `#[serde(skip)]` |
| Any | HTML or template comments, `robots.txt` and `.git` or backup files in web roots |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Response DTO | A dedicated output type listing only public fields |
| Field exclusion | `@JsonIgnore`, `json:"-"`, `#[serde(skip)]`, `[JsonIgnore]`, serializer `exclude` |
| Secrets in headers or body | Tokens sent in `Authorization` headers or POST bodies, never in URLs |
| Build stripping | Comments, source maps and debug files removed from shipped artifacts |

## Unsafe Shapes

1. **Whole object out.** An ORM entity or user record serialised to the client with its
   password hash, reset token or internal flags. Pattern: `direct`, `cross-file` (model
   in one file, handler in another).
2. **Secret in a URL.** Juliet bad (598): a password sent as a GET parameter. URLs land
   in proxy logs, browser history and `Referer` headers.
3. **Secret in a comment.** Juliet bad (615): credentials or internal hosts in a
   comment in a JSP or HTML page sent to the browser.
4. **Client bundle secret.** API keys or service credentials compiled into front-end
   code or mobile apps. Coordinate with crypto-and-secrets, which owns the literal.
5. **Uninitialised bytes out.** C structs with padding or unset fields sent over a socket.
6. **Public folder holds private files.** A static-file root (`express.static`, Flask
   `static_folder`, `wwwroot`, `public/`) that also contains config, keys, backups or
   uploads. Read the folder's contents, not just the route (538).

## Safe Shapes

- goodG2B: the field sent is public.
- goodB2G: a DTO, an exclusion annotation, or a POST body replaces the leaking channel.

## False Positive Traps

- Publishable keys meant for clients (Stripe `pk_`, Maps browser keys with referrer
  limits) are not secrets. Check the key type.
- Comments in server-side source that is never served are not 615.
- A user reading their own personal data is fine; another user reading it is 359.
