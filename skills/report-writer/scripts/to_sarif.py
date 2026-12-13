#!/usr/bin/env python3
"""Convert findings JSON (shared/finding-format.md) to SARIF 2.1.0. Standard library only.

Usage:
  python3 to_sarif.py FINDINGS.json [--dataflow MAP.json] [--srcroot file:///abs/path/]
                      [--include-rejected] [-o OUT.sarif]

Mapping (see ../rules/sarif-mapping.md): one rule per CWE (or per hunter when there is no
CWE), CWE taxa in runs[].taxonomies, data-flow paths in result.codeFlows.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import findings_common as fc  # noqa: E402

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
TOOL_NAME = "codetesting-sast"
TOOL_URI = "https://github.com/tastyfrankfurt/codetesting"
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub code scanning reads properties.security-severity (0.1 to 10) to rank alerts.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def location(file, line, message=None):
    loc = {"physicalLocation": {
        "artifactLocation": {"uri": file, "uriBaseId": "SRCROOT"},
        "region": {"startLine": int(line)}}}
    if message:
        loc["message"] = {"text": message}
    return loc


def build_rules(findings):
    rules, taxa = {}, {}
    for finding in findings:
        rid = fc.rule_id(finding)
        level = finding.get("severity", "info")
        rule = rules.get(rid)
        if rule is None:
            name = finding.get("cwe_name") or finding.get("title", rid)
            rule = {"id": rid, "name": rid.replace("-", ""),
                    "shortDescription": {"text": name},
                    "defaultConfiguration": {"level": LEVELS.get(level, "warning")},
                    "properties": {"tags": ["security", f"hunter/{finding.get('hunter', 'general')}"],
                                   "_rank": fc.rank(level, fc.SEVERITIES)}}
            number = fc.cwe_number(finding.get("cwe"))
            if number:
                rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{number}.html"
                rule["properties"]["tags"].append(f"external/cwe/cwe-{number}")
                rule["relationships"] = [{"target": {"id": number, "toolComponent": {"name": "CWE"}},
                                          "kinds": ["superset"]}]
                taxa.setdefault(number, {"id": number, "name": name,
                                         "helpUri": rule["helpUri"]})
            rules[rid] = rule
        # The rule carries the worst severity seen among its findings.
        if fc.rank(level, fc.SEVERITIES) < rule["properties"]["_rank"]:
            rule["properties"]["_rank"] = fc.rank(level, fc.SEVERITIES)
            rule["defaultConfiguration"]["level"] = LEVELS.get(level, "warning")
    ordered = sorted(rules.values(), key=lambda r: (int(fc.cwe_number(r["id"]) or 1e9), r["id"]))
    for rule in ordered:
        worst = fc.SEVERITIES[min(rule["properties"].pop("_rank"), len(fc.SEVERITIES) - 1)]
        if worst in SECURITY_SEVERITY:
            rule["properties"]["security-severity"] = SECURITY_SEVERITY[worst]
    return ordered, [taxa[k] for k in sorted(taxa, key=int)]


def code_flow(steps):
    locations = []
    for step in steps:
        note = step.get("note", "")
        if step.get("sanitisers"):
            note += " (sanitisers on path: " + ", ".join(step["sanitisers"]) + ")"
        locations.append({"location": location(step["file"], step["line"], note),
                          "kinds": [step["role"]]})
    return [{"threadFlows": [{"locations": locations}]}]


def build_result(finding, rule_index, flows, nodes):
    rid = fc.rule_id(finding)
    text = finding.get("title", rid)
    if finding.get("evidence"):
        text += ". " + finding["evidence"]
    result = {"ruleId": rid, "ruleIndex": rule_index[rid],
              "level": LEVELS.get(finding.get("severity"), "warning"),
              "message": {"text": text},
              "locations": [location(finding["file"], finding["line"])]}
    if finding.get("end_line"):
        result["locations"][0]["physicalLocation"]["region"]["endLine"] = int(finding["end_line"])
    number = fc.cwe_number(finding.get("cwe"))
    if number:
        result["taxa"] = [{"id": number, "toolComponent": {"name": "CWE"}}]
    steps = fc.resolve_path(finding, flows, nodes)
    if len(steps) > 1:
        result["codeFlows"] = code_flow(steps)
    key = f"{rid}|{finding['file']}|{finding.get('title', '')}"
    result["partialFingerprints"] = {
        "codetestingFinding/v1": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]}
    props = {k: finding[k] for k in ("id", "hunter", "severity", "confidence", "fix",
                                     "reasoning", "merged_from", "flow", "verifier_notes")
             if finding.get(k)}
    props["status"] = fc.status_of(finding)
    result["properties"] = props
    if props["status"] == "rejected":
        result["suppressions"] = [{"kind": "external",
                                   "justification": finding.get("verifier_notes", "rejected in triage")}]
    return result


def to_sarif(findings, flows, nodes, srcroot=None):
    rules, taxa = build_rules(findings)
    rule_index = {rule["id"]: i for i, rule in enumerate(rules)}
    run = {"tool": {"driver": {"name": TOOL_NAME, "informationUri": TOOL_URI,
                               "version": "0.1.0", "rules": rules}},
           "results": [build_result(f, rule_index, flows, nodes) for f in findings],
           "columnKind": "unicodeCodePoints"}
    if taxa:
        run["tool"]["driver"]["supportedTaxonomies"] = [{"name": "CWE"}]
        run["taxonomies"] = [{"name": "CWE", "organization": "MITRE",
                              "informationUri": "https://cwe.mitre.org/", "taxa": taxa}]
    if srcroot:
        run["originalUriBaseIds"] = {"SRCROOT": {"uri": srcroot.rstrip("/") + "/"}}
    return {"$schema": SCHEMA, "version": "2.1.0", "runs": [run]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("findings")
    parser.add_argument("--dataflow", help="Stage 02 data-flow map, used to resolve flow ids")
    parser.add_argument("--srcroot", help="absolute file:// URI of the reviewed source root")
    parser.add_argument("--include-rejected", action="store_true",
                        help="keep rejected findings, marked as suppressed")
    parser.add_argument("-o", "--output", help="write here instead of stdout")
    args = parser.parse_args(argv)
    _, findings = fc.load_findings(args.findings)
    flows, nodes = fc.load_dataflow(args.dataflow)
    sarif = to_sarif(fc.reportable(findings, args.include_rejected), flows, nodes, args.srcroot)
    text = fc.dumps(sarif, width=120) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
