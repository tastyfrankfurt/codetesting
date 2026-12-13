# Hunter: Information Exposure

Sensitive data reaching someone who should not see it: generic exposure (CWE-200), error messages and stack traces (209), logs (532, 533, 534, 535), memory not cleared (226, 244), secrets in query strings (598), shell error output (526), and comments holding secrets (615). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

Knowledge gap: `knowledge/cwe/info-exposure/` is not written yet (taxonomy priority 2). Use the
interim table below and the shared sub-files listed in Inputs, and cap confidence at medium.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> info-exposure -o /tmp/info-exposure-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Kinds | `knowledge/juliet/source-sink-kinds.md` | Sink kinds, Sanitiser kinds | Vocabulary until the family folder exists |
| Shared sub-files | `knowledge/cwe/injection/format-and-splitting.md` | Full file | Log sinks |
| Shared sub-files | `knowledge/cwe/crypto-and-secrets/secrets.md` | Full file | What counts as a secret |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Interim knowledge

| Sink | Unsafe when | Real guard |
|------|-------------|------------|
| `log-write` | Logger calls, `print`, `console.log` with passwords, tokens, keys, card numbers or personal data | Redaction or a fixed message with no sensitive fields |
| error response | Stack traces, exception text, SQL errors or debug pages returned to the client (`debug=True`, `printStackTrace` to the response) | Generic error to the client, detail to a server log |
| URL | Secrets in GET query strings, redirects or referrers | POST body or header |
| memory | Secret buffers freed or reused without clearing (C, C++) | `explicit_bzero`, `SecureZeroMemory`, `memset_s` |
| comment | Credentials or internal hosts in shipped comments | Removed from shipped files |

## Family checks

- **Know what is sensitive.** Passwords, tokens, keys, session ids, personal and payment data, internal paths and versions that help an attacker.
- **Who reads it.** A log readable only by operators is lower risk than a client-visible error. Say who can read the destination.
- **Debug switches.** Framework debug mode on in shipped config exposes traces and sometimes a console. Check the config the product ships with.
- **Not a duplicate.** A hard-coded secret is crypto-and-secrets. Report here only where the secret is exposed to a reader.

## Pair check in this family

goodG2B: the logged or returned value is not sensitive. goodB2G: the sink redacts, hashes or replaces the value with a fixed message.

## Severity guide

| Case | Severity |
|------|----------|
| Secrets or session tokens returned to clients | high |
| Stack traces or SQL errors to clients | medium |
| Sensitive data in server logs | low to medium |
| Version or path disclosure | low |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: log calls, exception handlers that write responses, and debug settings in the files the worklist touches.
3. Write `stages/03-hunt/output/info-exposure-candidates.json` with id prefix `inf`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Reader named | Every finding says who can read the exposed data |
| Validator clean | `validate_candidates.py` reports no errors |
