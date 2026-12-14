#!/usr/bin/env python3
"""Golden tests for the report-writer scripts. Standard library only.

Regenerates every example under ../examples/<scenario>/ and compares it with the
committed expected-report.md and expected-report.sarif.json, then runs the SARIF checks.
Set SARIF_SCHEMA=/path/to/sarif-schema-2.1.0.json to add the official schema check.

Usage: python3 skills/report-writer/scripts/test_report_writer.py [--update]
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import findings_common as fc  # noqa: E402
import page_output  # noqa: E402
import to_markdown  # noqa: E402
import to_sarif  # noqa: E402
import validate_sarif  # noqa: E402

EXAMPLES = HERE.parent / "examples"


def render(scenario):
    target, findings = fc.load_findings(scenario / "findings.json")
    dataflow = scenario / "dataflow.json"
    flows, nodes = fc.load_dataflow(dataflow if dataflow.is_file() else None)
    scope_file = scenario / "scope.md"
    scope = scope_file.read_text(encoding="utf-8") if scope_file.is_file() else None
    keep = fc.reportable(findings)
    md = to_markdown.to_markdown(target or scenario.name, keep, flows, nodes, scope)
    sarif = to_sarif.to_sarif(keep, flows, nodes)
    return md, fc.dumps(sarif, width=120) + "\n", sarif


def main():
    update = "--update" in sys.argv[1:]
    schema = os.environ.get("SARIF_SCHEMA")
    failures = 0
    for scenario in sorted(p for p in EXAMPLES.iterdir() if p.is_dir()):
        md, sarif_text, sarif = render(scenario)
        for name, text in (("expected-report.md", md), ("expected-report.sarif.json", sarif_text)):
            path = scenario / name
            if update:
                path.write_text(text, encoding="utf-8")
            elif path.read_text(encoding="utf-8") != text:
                failures += 1
                print(f"FAIL  {scenario.name}/{name} differs from generated output")
        errors = validate_sarif.builtin_checks(sarif)
        if schema:
            found, note = validate_sarif.schema_checks(sarif, schema)
            errors += found or ([note] if note else [])
        for msg in errors:
            failures += 1
            print(f"FAIL  {scenario.name}: {msg}")
        if json.loads(sarif_text) != sarif:
            failures += 1
            print(f"FAIL  {scenario.name}: compact JSON does not round-trip")
        parts = page_output.page_markdown(md.splitlines(), "r.md", 60)
        joined = [ln for i, p in enumerate(parts) for ln in (p if i == 0 else p[2:])]
        if joined != md.splitlines() or max(len(p) for p in parts) > 60:
            failures += 1
            print(f"FAIL  {scenario.name}: paged Markdown loses lines or overruns")
        if json.loads(page_output.compact(sarif)) != sarif:
            failures += 1
            print(f"FAIL  {scenario.name}: paged SARIF does not round-trip")
        print(f"{'FAIL' if failures else 'OK'}    {scenario.name}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
