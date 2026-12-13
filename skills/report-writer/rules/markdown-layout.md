# Markdown Report Layout

What `scripts/to_markdown.py` writes, in order. Output is deterministic, so the same findings
always give the same file and diffs between runs show real changes.

## Sections

1. `# SAST report: <target>`
2. `## Summary`: count of reported findings, a severity table (all five levels, zeros kept),
   and up to three top risks: the highest severity findings at medium or above, across all sections.
3. `## Scope`: the `--scope` file verbatim, or a note that no scope was given.
4. `## Findings`: security findings from every hunter except the three below, worst first.
5. `## Suspected malicious code`: `malicious-code` hunter findings.
6. `## Dead code`: `dead-code` hunter findings.
7. `## External call inventory`: `external-calls` hunter findings, including `info` entries.
8. `## Needs human review`: a one-line list of every `needs-human` finding, wherever it sits.

Empty sections stay in the report with a one-line "No ... findings." so a reader can tell
that the hunter ran and found nothing.

## Finding block

```
### [<id>] <title>

| Field | Value |      Severity, Confidence, Status, CWE (linked), Location, Hunter
**Evidence:** ...
**Data-flow path (<flow id>):**   numbered steps: `file:line` (role): note
**Why it matters:** <reasoning>
**Fix:** <fix, or "No fix guidance recorded yet.">
Merged from: <ids>
```

Lines are left out when the field is empty, except Fix, which always shows so gaps are visible.

## Ordering

By severity (critical first), then confidence (high first), then file, line and id.

## Safety

Evidence, titles, reasoning and path notes come from target code and hunters. They are escaped
(`<`, `>` and `|`) so the report cannot carry HTML or break its tables.
