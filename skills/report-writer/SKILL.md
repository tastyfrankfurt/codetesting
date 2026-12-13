---
name: report-writer
description: Turn verified findings into a human-readable Markdown report and a SARIF 2.1.0 file for tools. Use in Stage 05.
---

# Report Writer

## When to use

Stage 05 (Report), once Stage 04 has written `<target-slug>-findings.json`. It can also
preview Stage 03 candidate findings, which have no `status` yet and are shown as `candidate`.

## Inputs

| Input | Where it comes from |
|-------|---------------------|
| Verified findings | `stages/04-triage/output/<target-slug>-findings.json` (shape in `shared/finding-format.md`) |
| Data-flow map (optional) | `stages/02-dataflow/output/<target-slug>-dataflow.json`, resolves each finding's `flow` id into a path |
| Scope (optional) | A short Markdown file you write from the intake's Scope and Exclusions sections |

The findings file may be a bare list or `{"target": "<slug>", "findings": [...]}`.

## Steps

1. Write `stages/05-report/output/<target-slug>-scope.md`: two to four lines on what was
   reviewed and what was excluded, taken from `stages/01-intake/output/<target-slug>-intake.md`.
2. Build the human report:
   `python3 skills/report-writer/scripts/to_markdown.py <findings.json> --dataflow <map.json> --scope <scope.md> -o stages/05-report/output/<target-slug>-report.md`
3. Build the machine report:
   `python3 skills/report-writer/scripts/to_sarif.py <findings.json> --dataflow <map.json> -o stages/05-report/output/<target-slug>-report.sarif`
   Add `--srcroot file:///abs/path/to/target/` if the consumer needs absolute paths.
4. Check it: `python3 skills/report-writer/scripts/validate_sarif.py <report.sarif> [--schema <sarif-schema-2.1.0.json>]`.
   The docstring of that script says where to get the official schema. Fix any error before step 5.
5. Read the generated Markdown summary. If the top risks need context a reader would miss,
   add one plain-English paragraph under "Summary". Do not change ids, counts or findings.
6. Report both file paths to the lead agent or the person.
7. Only if the report will be kept in the repository (an evaluation, a golden example),
   page it to the 150-line rule. A real run easily passes 1,000 lines:
   `python3 skills/report-writer/scripts/page_output.py md <report.md> <dir> --prefix <slug>-report`
   `python3 skills/report-writer/scripts/page_output.py json <report.sarif> <dir>/<slug>.sarif`
   The paged SARIF has one result per line and is still valid; validate it again.

Both converters drop `rejected` findings by default. `--include-rejected` keeps them, and the
SARIF output then marks them with a `suppressions` entry so tools hide them.

## Rules to load on demand

| File | Load when |
|------|-----------|
| `rules/sarif-mapping.md` | You need to know how a finding field lands in SARIF, or a SARIF consumer rejects the file |
| `rules/markdown-layout.md` | You need to change or explain the human report's sections |

## Examples and tests

`examples/flows/` (tainted paths, one from the map and one inline) and `examples/inventory/`
(malicious code, external call, dead code, a rejected finding) each hold the input findings,
the expected Markdown and the expected SARIF. After changing a script, run:
`python3 skills/report-writer/scripts/test_report_writer.py` (add `--update` to accept new output,
and set `SARIF_SCHEMA=<schema path>` to include the official schema check).

## Output

`stages/05-report/output/<target-slug>-report.md` and `<target-slug>-report.sarif`.

## Pitfalls

- Committing an unpaged report. Stage outputs are gitignored for a reason; page anything
  you copy into the repository (step 7).
- Never edit the generated SARIF by hand. Fix the findings file or the script, then regenerate.
- Finding text comes from untrusted target code. The Markdown writer escapes `<`, `>` and `|`;
  keep it that way if you change the layout.
- `file` paths must stay relative to the target root, with forward slashes, or SARIF viewers
  cannot open the location.
- A finding with a `flow` id but no data-flow map gets no path. Pass `--dataflow`, or put a
  `flow_path` on the finding.
