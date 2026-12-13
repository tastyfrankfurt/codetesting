# Hunter: Web Output

Untrusted data written into a web response: cross-site scripting (CWE-79, 80, 81, 83), open redirect (601), cookie flags and sensitive persistent cookies (614, 539), and authorisation bypass through a user-controlled SQL key (566). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

Knowledge gap: `knowledge/cwe/web-output/` is not written yet (taxonomy priority 2). Use the
interim table below and the shared sub-files listed in Inputs, and cap confidence at medium.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> web-output -o /tmp/web-output-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Kinds | `knowledge/juliet/source-sink-kinds.md` | Sink kinds, Sanitiser kinds | Vocabulary until the family folder exists |
| Shared sub-files | `knowledge/cwe/injection/format-and-splitting.md` | Full file | Cwe-113 headers |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Interim knowledge

| Sink | Unsafe when | Real guard |
|------|-------------|------------|
| `http-response` body | `innerHTML`, `outerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, `Markup`, `mark_safe`, `\|safe`, `{% autoescape off %}`, `getWriter().print`, `Response.Write`, string-built HTML returned by a handler | Context encoding (HTML body, attribute, JS string, URL) or an autoescaping template |
| redirect | `redirect(x)`, `sendRedirect(x)`, `Location` header, `window.location = x` | Relative path only, or host on an allowlist |
| cookie | `set_cookie`, `addCookie`, `Set-Cookie` without `Secure` or `HttpOnly`, long expiry holding a secret | `Secure`, `HttpOnly`, `SameSite`, session lifetime |
| record key (566) | Query by a request id with no ownership check | Ownership check on every path |

## Family checks

- **Context decides the guard.** HTML-encoding is not a guard inside a `<script>` block, an unquoted attribute, a `javascript:` URL or a CSS value. Match the encoder to the exact context.
- **Autoescape.** Templates that autoescape by default are the B2G twin. Look for the bypasses: `|safe`, `Markup`, `mark_safe`, `{% autoescape off %}`, `dangerouslySetInnerHTML`, `v-html`.
- **Content type.** A handler returning a plain string is HTML in Flask, Express and similar unless the content type says otherwise. JSON with `application/json` is the B2G twin.
- **Stored.** A `db-read` source is stored XSS when another entry point writes that field from user input.
- **Redirect.** `startswith('/')` alone allows `//evil.example`. Require a parsed host check or a fixed map.

## Pair check in this family

Server-generated content (ids, constants, numbers after `int()`) reaching the same response is goodG2B.

## Severity guide

| Case | Severity |
|------|----------|
| Stored XSS, or reflected XSS on an authenticated page | high |
| Reflected XSS needing a crafted link | medium |
| Open redirect | low to medium |
| Missing cookie flag | low |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: response writers, template renders with `|safe`, redirect calls and cookie setters in the files the worklist touches.
3. Write `stages/03-hunt/output/web-output-candidates.json` with id prefix `web`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Context named | Every XSS finding names the output context it lands in |
| Validator clean | `validate_candidates.py` reports no errors |
