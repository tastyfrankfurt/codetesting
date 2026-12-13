# Stage 05: Report

Turn verified findings into the final report in {{FINDING_FORMAT}}.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Previous stage | `../04-triage/output/<target-slug>-findings.json` | Confirmed, likely and needs-human findings | What to report |
| Previous stage | `../01-intake/output/<target-slug>-intake.md` | Scope, Exclusions | State what was and was not reviewed |

## Process

1. Write a short summary: scope, counts by severity, and the top three risks in plain English.
2. List findings by severity, each with location, flow, evidence and fix.
3. Add separate sections for dead code, suspected malicious code and the external-call inventory.
4. List exclusions and anything marked `needs-human`.
5. Export in the configured format and save to `output/`.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Traceable | Every reported finding keeps its id from triage |
| Scope stated | The report says what was excluded |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Report | `output/<target-slug>-report.*` | {{FINDING_FORMAT}} |
