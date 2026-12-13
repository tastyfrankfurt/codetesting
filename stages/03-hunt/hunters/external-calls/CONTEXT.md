# Hunter: External Calls

Find every place the code can reach an internet location, and flag the ones that are unexpected or unsafe.
Expected domains, not flagged: {{ALLOWED_DOMAINS}}.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Data-flow map | `../../../02-dataflow/output/<target-slug>-dataflow.json` | `external_calls`, `flows` | Calls already found and what data reaches them |
| Format | `../../../../shared/finding-format.md` | Candidate finding, scales | Output shape |
| Skill | `../../../../skills/external-call-finder/SKILL.md` | Full file, once it exists | Static search for URLs, hosts, IPs and network APIs |
| Target | `targets/<project>/` | All files in scope, including config | Catch calls the map missed |

## Process

1. Collect URLs, hostnames and IP literals from code and config.
2. Collect network API calls (sockets, HTTP clients, DNS lookups, downloaders) and resolve their destinations where possible.
3. For each call, record destination, protocol, whether TLS is verified, and what data is sent.
4. Flag destinations not in the allowed list, plain-text transport, disabled certificate checks, and user-controlled destinations (possible SSRF).
5. Write candidates to `../../output/external-calls-candidates.json`, plus the full call inventory as `info` entries.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Inventory complete | Every entry in the map's `external_calls` appears in the output |
| Destination shown | Every finding names a destination, or says it is computed at runtime and from what |
