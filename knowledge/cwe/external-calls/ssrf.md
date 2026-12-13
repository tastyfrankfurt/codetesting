# External Calls: Server-Side Request Forgery

Part of `index.md`. CWE-918, and naming lookups to attacker-chosen destinations (JNDI).

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `http-request` | `new URL(data).openStream()`, `requests.get(url)`, `fetch(url)`, `http.Get(url)` with a destination from input |
| naming lookup | `InitialContext.lookup(data)`, log libraries that expand `${jndi:...}` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| fixed or allowlisted destination | Input picks among fixed destinations by id |
| SSRF guard | Resolve the host, reject private, loopback and link-local ranges, re-check after redirects |

## Unsafe Shapes

1. **User-controlled destination.** `new URL(request.getParameter("u")).openStream()`,
   or a JNDI lookup of a user string. Patterns: all.
2. **User-controlled path or host part.** Input concatenated into the host or scheme,
   not only the query string.

## Safe Shapes

- goodG2B: the destination is a constant and input reaches only the body or query.
- goodB2G: an SSRF guard that resolves and re-checks the host dominates the call.

## False Positive Traps

- Input that only fills a query parameter of a fixed host is not SSRF, though it may
  leak data (see `inventory.md`).
