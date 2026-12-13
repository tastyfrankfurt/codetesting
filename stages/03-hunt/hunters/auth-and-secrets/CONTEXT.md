# Hunter: Authentication and Secrets

How the program proves who a caller is: improper authentication and alternate paths (CWE-287, 288, 290), brute force and weak or default credentials (307, 521, 1391), user enumeration (204), unverified change and weak recovery (620, 640), session fixation, expiry and CSRF (384, 613, 352), token verification and replay (347, 345, 294), skippable MFA (308), and single sign-on callbacks (346, 303). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review; the family itself is confirmed.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> auth-and-secrets -o /tmp/auth-and-secrets-worklist.json` | Read the whole output file | Flows, lone nodes, every entry point, and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/auth-and-secrets/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like, per language |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths, plus auth, session and settings modules | Confirm each path |

## Family checks

- **List every way in.** From `entry_points`, mark login, token, reset, MFA, SSO callback and API key paths. Compare their checks; the weakest one is the real control.
- **Read the session and token config.** Signing secrets, expiry, rotation on login, CSRF settings and cookie options often live in settings files, not handlers.
- **Fail open.** A verify call whose error is swallowed and the user logged in anyway is the worst case. Note the swallow for resource-and-errors.
- **Ownership of overlaps.** A route with no authentication at all is access-control's finding (`routes.md`); a literal secret in code is crypto-and-secrets' finding (`secrets.md`); a magic password is malicious-code's. Write a note to the owner and report here only the mechanism flaw, such as a token accepted without a signature check. The value of a signing secret or a seeded password, weak or default, is crypto-and-secrets' finding: note it, do not report it twice.

## Pair check in this family

goodG2B: the code path is not an authentication decision (a public page, a display-only decode). goodB2G: the framework or code verifies, throttles, rotates or expires as the knowledge file requires, before the identity is trusted.

## Severity guide

| Case | Severity |
|------|----------|
| Token accepted without signature check, alternate login path, spoofable identity header | critical |
| Weak or default session or token signing secret in shipped config | high |
| Session fixation, no expiry, CSRF on a state-changing cookie route | medium |
| No login throttling, user enumeration | medium, low behind a gateway the repository shows |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: login and token handlers, `secret_key` and session settings, token decode and verify calls (`jwt.decode`, `ParseUnverified`, `ReadJwtToken`, `dangerous_insecure_decode`), identity headers, OAuth and SAML callbacks, CSRF exemptions and reset-token code in the files the worklist touches and the settings they import.
3. Write `stages/03-hunt/output/auth-and-secrets-candidates.json` with id prefix `auth`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Ways in listed | The output lists each authentication path found and which checks it has |
| Validator clean | `validate_candidates.py` reports no errors |
