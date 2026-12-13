# Hunter: Malicious Code

Find code that looks intentionally harmful: backdoors, hidden triggers, obfuscation and data theft.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Data-flow map | `../../../02-dataflow/output/<target-slug>-dataflow.json` | `external_calls`, `unreached`, `sinks` | Where harmful behaviour would surface |
| Format | `../../../../shared/finding-format.md` | Candidate finding, scales | Output shape |
| Target | `targets/<project>/` | Files the map points to, plus build and install scripts | Confirm each case |

## Process

1. Look for hardcoded credentials, magic values that bypass checks, and hidden accounts.
2. Look for time, date, host or input triggers that switch behaviour on.
3. Look for obfuscation: encoded strings decoded at runtime, dynamic eval, packed blobs, unusual reflection.
4. Look for data leaving the system: reads of secrets or user data that flow to `external_calls`.
5. Check build, install and post-install scripts for downloads and execution.
6. Write candidates to `../../output/malicious-code-candidates.json`.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Intent stated | Every finding explains why it looks deliberate rather than careless |
| Decoded evidence | Obfuscated strings are decoded statically in the evidence, never by running target code |
