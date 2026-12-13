#!/usr/bin/env python3
"""Convert findings JSON (shared/finding-format.md) to a human-readable Markdown report.

Usage:
  python3 to_markdown.py FINDINGS.json [--dataflow MAP.json] [--scope SCOPE.md]
                         [--target NAME] [--include-rejected] [-o OUT.md]

Layout (see ../rules/markdown-layout.md): summary, scope, findings by severity, then
sections for suspected malicious code, dead code, the external-call inventory, and
findings that need a human. Standard library only, output is deterministic.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_common as fc  # noqa: E402


def esc(text):
    """Target-derived text is untrusted: stop it adding HTML or breaking tables."""
    return str(text).replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|")


def cwe_link(cwe):
    number = fc.cwe_number(cwe)
    if not number:
        return cwe or "n/a"
    return f"[CWE-{number}](https://cwe.mitre.org/data/definitions/{number}.html)"


def summary(target, findings):
    counts = fc.count_by_severity(findings)
    lines = [f"# SAST report: {target}", "", "## Summary", "",
             f"{len(findings)} findings reported.", "",
             "| Severity | Count |", "|----------|-------|"]
    lines += [f"| {level} | {counts[level]} |" for level in fc.SEVERITIES]
    top = [f for f in findings if f.get("severity") in ("critical", "high", "medium")][:3]
    lines += ["", "Top risks:", ""]
    if top:
        lines += [f"{i}. **{esc(f.get('title', f.get('id')))}** ({f.get('severity')}, "
                  f"`{f.get('file')}:{f.get('line')}`)" for i, f in enumerate(top, 1)]
    else:
        lines.append("None at medium severity or above.")
    return lines


def scope(scope_text):
    body = scope_text.strip() if scope_text else "Scope was not provided to the report writer."
    return ["", "## Scope", "", body]


def path_lines(steps):
    lines = []
    for i, step in enumerate(steps, 1):
        note = f": {esc(step['note'])}" if step.get("note") else ""
        lines.append(f"   {i}. `{step['file']}:{step['line']}` ({step['role']}){note}")
        if step.get("sanitisers"):
            lines.append(f"      Sanitisers on path: {', '.join(step['sanitisers'])}")
    return lines


def finding_block(finding, flows, nodes):
    title = finding.get("title", "Untitled finding")
    lines = ["", f"### [{finding.get('id', '?')}] {esc(title)}", ""]
    rows = [("Severity", finding.get("severity", "n/a")),
            ("Confidence", finding.get("confidence", "n/a")),
            ("Status", fc.status_of(finding)),
            ("CWE", cwe_link(finding.get("cwe"))),
            ("Location", f"`{finding.get('file')}:{finding.get('line')}`"),
            ("Hunter", finding.get("hunter", "n/a"))]
    lines += ["| Field | Value |", "|-------|-------|"]
    lines += [f"| {name} | {value} |" for name, value in rows]
    if finding.get("evidence"):
        lines += ["", f"**Evidence:** {esc(finding['evidence'])}"]
    steps = fc.resolve_path(finding, flows, nodes)
    if steps:
        flow_id = f" ({finding['flow']})" if finding.get("flow") else ""
        lines += ["", f"**Data-flow path{flow_id}:**", ""] + path_lines(steps)
    if finding.get("reasoning"):
        lines += ["", f"**Why it matters:** {esc(finding['reasoning'])}"]
    lines += ["", f"**Fix:** {finding.get('fix') or 'No fix guidance recorded yet.'}"]
    if finding.get("merged_from"):
        lines += ["", f"Merged from: {', '.join(finding['merged_from'])}"]
    return lines


def section(title, findings, flows, nodes, empty):
    lines = ["", f"## {title}"]
    if not findings:
        return lines + ["", empty]
    by_level = {}
    for finding in findings:
        by_level.setdefault(finding.get("severity", "info"), []).append(finding)
    for level in fc.SEVERITIES + sorted(set(by_level) - set(fc.SEVERITIES)):
        group = by_level.get(level)
        if not group:
            continue
        for finding in group:
            lines += finding_block(finding, flows, nodes)
    return lines


def needs_human(findings):
    lines = ["", "## Needs human review", ""]
    flagged = [f for f in findings if fc.status_of(f) == "needs-human"]
    if not flagged:
        return lines + ["Nothing was marked for human review."]
    return lines + [f"- [{f.get('id')}] {esc(f.get('title'))} (`{f.get('file')}:{f.get('line')}`)"
                    for f in flagged]


def to_markdown(target, findings, flows, nodes, scope_text=None):
    lines = summary(target, findings) + scope(scope_text)
    groups = {name: [] for name in ["Findings", *fc.SPECIAL_SECTIONS.values()]}
    for finding in findings:
        groups[fc.section_of(finding)].append(finding)
    lines += section("Findings", groups["Findings"], flows, nodes, "No security findings.")
    for hunter, title in fc.SPECIAL_SECTIONS.items():
        lines += section(title, groups[title], flows, nodes, f"No {hunter} findings.")
    lines += needs_human(findings)
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("findings")
    parser.add_argument("--dataflow", help="Stage 02 data-flow map, used to resolve flow ids")
    parser.add_argument("--scope", help="Markdown file with scope and exclusions")
    parser.add_argument("--target", help="target name, if the findings file has none")
    parser.add_argument("--include-rejected", action="store_true")
    parser.add_argument("-o", "--output", help="write here instead of stdout")
    args = parser.parse_args(argv)
    target, findings = fc.load_findings(args.findings)
    flows, nodes = fc.load_dataflow(args.dataflow)
    scope_text = Path(args.scope).read_text(encoding="utf-8") if args.scope else None
    text = to_markdown(args.target or target or "unnamed target",
                       fc.reportable(findings, args.include_rejected), flows, nodes, scope_text)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
