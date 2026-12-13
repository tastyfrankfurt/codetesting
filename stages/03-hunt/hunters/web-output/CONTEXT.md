# Hunter: Web Output

Untrusted data written into a web response: cross-site scripting (CWE-79, 80, 81, 83), open redirect (601), cookie flags and sensitive persistent cookies (614, 1004, 539), and headers that loosen browser protections (942 CORS, 1021 framing), context-wrong encoding (116) and missing framework protections (693). Record keys from the request (566, 639) belong to access-control. Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> web-output -o /tmp/web-output-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/web-output/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like, per language |
| Hardening | `knowledge/cwe/web-output/hardening.md` | Full file, whenever the map has an `http-route` entry point | Checks for absent protections, which no flow reaches |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Context decides the guard.** HTML-encoding is not a guard inside a `<script>` block, an unquoted attribute, a `javascript:` URL or a CSS value. Match the encoder to the exact context.
- **Autoescape.** Templates that autoescape by default are the B2G twin. Look for the bypasses: `|safe`, `Markup`, `mark_safe`, `{% autoescape off %}`, `dangerouslySetInnerHTML`, `v-html`.
- **Content type.** A handler returning a plain string is HTML in Flask, Express and similar unless the content type says otherwise. JSON with `application/json` is the B2G twin.
- **Stored.** A `db-read` source is stored XSS when another entry point writes that field from user input.
- **Redirect.** `startswith('/')` alone allows `//evil.example`. Require a parsed host check or a fixed map.
- **Cookies and headers.** Decide sensitivity first: only session, token or personal-data cookies need `Secure` and `HttpOnly`. A reflected `Origin` with credentials allowed is the CORS bad case.
- **Absences count.** Missing header middleware, a framework banner, middleware in the wrong order or a default session cookie name never show up as a flow. Run the `hardening.md` checklist once on the app setup file and report what runs, not what commented-out code would do.
- **Hand-offs.** A record chosen by a request id with no owner check goes to access-control as a note.

## Pair check in this family

Server-generated content (ids, constants, numbers after `int()`) reaching the same response is goodG2B.

## Severity guide

| Case | Severity |
|------|----------|
| Stored XSS, or reflected XSS on an authenticated page | high |
| Reflected XSS needing a crafted link | medium |
| Open redirect | low to medium |
| Reflected `Origin` with credentials on authenticated data | high |
| Missing cookie flag on a session cookie, framing on a sensitive page | low |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: response writers, template renders with `|safe`, redirect calls, cookie setters and CORS config in the files the worklist touches. Most cookie and header findings come from this sweep, not from flows.
3. Hardening sweep: open the file that builds the app and walk the `hardening.md` checklist (H1 to H8). One finding per failed check, citing the setup line.
4. Write `stages/03-hunt/output/web-output-candidates.json` with id prefix `web`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Context named | Every XSS finding names the output context it lands in |
| Validator clean | `validate_candidates.py` reports no errors |
