# Hunter: Information Exposure

Sensitive data reaching someone who should not see it: generic and personal data exposure (CWE-200, 359), error messages and stack traces (209, 210, 550), logs and shell output (532, 533, 534, 535, 526), memory not cleared or swappable (14, 226, 244, 591), secrets in query strings (598), and comments holding secrets (615). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> info-exposure -o /tmp/info-exposure-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/info-exposure/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like, per language |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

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
