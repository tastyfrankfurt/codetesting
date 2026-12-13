# Stage 05: Report

Turn verified findings into the final report in {{FINDING_FORMAT}}. The standard pair is a
human-readable Markdown report and a SARIF 2.1.0 file for tools, both built by `skills/report-writer/`.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Previous stage | `../04-triage/output/<target-slug>-findings.json` | Confirmed, likely and needs-human findings | What to report |
| Previous stage | `../01-intake/output/<target-slug>-intake.md` | Scope, Exclusions | State what was and was not reviewed |
| Map | `../02-dataflow/output/<target-slug>-dataflow.json` | `flows` | Data-flow path for each finding |
| Skill | `../../skills/report-writer/SKILL.md` | Full file | How to run the converters |

## Process

1. Write `output/<target-slug>-scope.md` from the intake's Scope and Exclusions sections.
2. Run the report-writer skill to build the Markdown report: summary, scope, findings by
   severity, then dead code, suspected malicious code, the external-call inventory and
   anything marked `needs-human`.
3. Run it again to build the SARIF file, with data-flow paths as `codeFlows` and CWEs as taxa.
4. Validate the SARIF with the skill's `validate_sarif.py` and fix any error.
5. Add a plain-English paragraph to the summary only if the top risks need context.
6. If the report is to be kept in the repository, page both files with the skill's
   `page_output.py` so each stays at 150 lines or fewer.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Traceable | Every reported finding keeps its id from triage, in both files |
| Scope stated | The Markdown report says what was excluded |
| SARIF valid | `validate_sarif.py` passes, with the official schema when it is available |
| Same findings | Markdown and SARIF report the same finding ids |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Human report | `output/<target-slug>-report.md` | Markdown, layout in `skills/report-writer/rules/markdown-layout.md` |
| Machine report | `output/<target-slug>-report.sarif` | SARIF 2.1.0 JSON, mapping in `skills/report-writer/rules/sarif-mapping.md` |
