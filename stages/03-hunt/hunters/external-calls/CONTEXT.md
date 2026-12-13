# Hunter: External Calls

Find every place the code can reach an internet location, and flag the ones that are unexpected or unsafe.
Covers CWE-319, 494, 829, 918, 941, 295 and 1104. Expected domains, not flagged: {{ALLOWED_DOMAINS}}.
Paths are relative to the repository root.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Steps 1, 3, 6 and Scripts | Worklist, xref, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> external-calls -o /tmp/external-calls-worklist.json` | Read the whole output file | Calls the map found and the data reaching them |
| Skill | `skills/external-call-finder/SKILL.md` | Full file | Static inventory of calls, URLs, IPs, TLS and install hooks |
| Knowledge | `knowledge/cwe/external-calls/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What risky looks like |
| Dependencies | `knowledge/cwe/external-calls/dependencies.md` | Full file, whenever a manifest or lock file is in scope | Old and abandoned packages the build fetches |
| Format | `skills/hunter-kit/rules/candidate-file.md` | Full file | Output shape |
| Target | `targets/<project>/` | All files in scope, including config and build files | Catch calls the map missed |

## Process

1. Cut the worklist (hunter-kit step 1), then run the external-call-finder scan. While
   setup is unanswered, omit `--allow`, treat every destination as unlisted, and say
   `allowed list not configured` in each unlisted finding's evidence.
2. Reconcile the two: every map `external_calls` node and every scan `calls` entry
   becomes one inventory item. Calls only the scan found are leads for the mapper.
3. For each call, record destination (literal, config, env or input), protocol, TLS
   validation, and what data is sent (from flows ending at the call).
4. Write one `info` inventory finding per call: `cwe` empty, title `Outbound <protocol>
   call to <destination>`, evidence naming the data sent.
5. Raise a separate finding when a call is risky:

| Case | CWE | Severity |
|------|-----|----------|
| Destination controlled by input | CWE-918 | high, critical if internal services are reachable |
| Code or update fetched then run or loaded with no signature check | CWE-494 | high |
| TLS validation disabled on a live path | CWE-295 | medium to high |
| Secrets or personal data over plaintext | CWE-319 | medium to high |
| User data or secrets sent to a third party | CWE-200 or none | medium, plus a `malicious-code:` note if undisclosed |
| Destination not on the allowed list, IP literal or suspicious host | none | low, plus a `malicious-code:` note if covert |
| Old, vulnerable or abandoned dependency (from the manifest sweep in `dependencies.md`) | CWE-1104 | per `dependencies.md`, confidence medium at most |

6. Write `stages/03-hunt/output/external-calls-candidates.json` with id prefix `ext`. URL
   literals that never reach a network sink (doc URIs, namespaces) go in `suppressed` with
   shape `legitimate`. An `example` host that code really calls is an inventory item.
   Run the validator.

## Rules

- The pair method applies to CWE-918 only: a fixed or allowlisted destination is the
  goodG2B twin, an SSRF guard that resolves and re-checks the host is the goodB2G twin.
  Add the `Pair check:` line to CWE-918 findings.
- A URL literal is a call only if it reaches a network sink. Use the map and xref.
- Cleartext secrets are also a crypto-and-secrets fact. Report them here when this call
  is the sink; triage merges duplicates.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Inventory complete | Every map `external_calls` id and every scan `calls` entry appears in the output |
| Destination shown | Every finding names a destination, or says it is computed at runtime and from what |
| Data named | Every inventory item says what data is sent, or `none found` |
| Validator clean | `validate_candidates.py` reports no errors |
