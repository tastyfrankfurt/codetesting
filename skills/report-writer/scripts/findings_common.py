"""Shared helpers for the report-writer scripts. Standard library only.

Loads verified findings (Stage 04) or candidate findings (Stage 03), filters the ones worth
reporting, sorts them, and resolves each finding's data-flow path from either its own
optional `flow_path` field or the Stage 02 data-flow map.
"""
import json
import re
from pathlib import Path

SEVERITIES = ["critical", "high", "medium", "low", "info"]
CONFIDENCES = ["high", "medium", "low"]
REPORTABLE = {"confirmed", "likely", "needs-human", "candidate"}
# Hunters whose output gets its own report section instead of the main findings list.
SPECIAL_SECTIONS = {
    "malicious-code": "Suspected malicious code",
    "dead-code": "Dead code",
    "external-calls": "External call inventory",
}
CWE_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)


def load_json(path):
    with Path(path).open(encoding="utf-8") as handle:
        return json.load(handle)


def load_findings(path):
    """Return (target, findings). Accepts a bare list or {"target": ..., "findings": [...]}."""
    data = load_json(path)
    if isinstance(data, list):
        return None, data
    return data.get("target"), list(data.get("findings", []))


def status_of(finding):
    """Candidate findings from Stage 03 have no status yet."""
    return finding.get("status", "candidate")


def reportable(findings, include_rejected=False):
    keep = []
    for finding in findings:
        if status_of(finding) in REPORTABLE or include_rejected:
            keep.append(finding)
    return sorted(keep, key=sort_key)


def rank(value, order):
    return order.index(value) if value in order else len(order)


def sort_key(finding):
    return (rank(finding.get("severity"), SEVERITIES),
            rank(finding.get("confidence"), CONFIDENCES),
            finding.get("file", ""), finding.get("line", 0), finding.get("id", ""))


def cwe_number(cwe):
    """'CWE-78' -> '78'. Returns None for anything that is not a CWE id."""
    match = CWE_RE.match(str(cwe or "").strip())
    return match.group(1) if match else None


def rule_id(finding):
    """Findings group into rules by CWE, or by hunter when no CWE applies."""
    number = cwe_number(finding.get("cwe"))
    if number:
        return f"CWE-{number}"
    return f"SAST-{finding.get('hunter', 'general')}"


def load_dataflow(path):
    """Return (flows_by_id, nodes_by_id) from a Stage 02 data-flow map, or empty dicts."""
    if not path:
        return {}, {}
    data = load_json(path)
    flows = {flow["id"]: flow for flow in data.get("flows", []) if "id" in flow}
    nodes = {}
    for key in ("sources", "sinks", "sanitisers", "external_calls", "unreached"):
        for node in data.get(key, []):
            if "id" in node:
                nodes[node["id"]] = node
    return flows, nodes


def describe_node(node):
    if not node:
        return ""
    parts = [node.get("kind", ""), node.get("expr", "")]
    return ": ".join(part for part in parts if part)


def resolve_path(finding, flows, nodes):
    """Return the finding's source-to-sink steps as [{file, line, note, role}].

    A finding's own `flow_path` wins. Otherwise the `flow` id is looked up in the map.
    The first step is marked as the source and the last as the sink.
    """
    raw = finding.get("flow_path")
    flow = flows.get(finding.get("flow")) if finding.get("flow") else None
    if not raw and flow:
        raw = flow.get("path", [])
    steps = [dict(step) for step in (raw or []) if "file" in step and "line" in step]
    if not steps:
        return []
    for step in steps:
        step.setdefault("role", "step")
        step.setdefault("note", "")
    steps[0]["role"] = "source"
    steps[-1]["role"] = "sink" if len(steps) > 1 else steps[-1]["role"]
    if flow:
        if not steps[0]["note"]:
            steps[0]["note"] = describe_node(nodes.get(flow.get("source")))
        if len(steps) > 1 and not steps[-1]["note"]:
            steps[-1]["note"] = describe_node(nodes.get(flow.get("sink")))
        sanitisers = [describe_node(nodes.get(s)) or s for s in flow.get("sanitisers", [])]
        if sanitisers:
            steps[-1]["sanitisers"] = sanitisers
    return steps


def section_of(finding):
    return SPECIAL_SECTIONS.get(finding.get("hunter"), "Findings")


def count_by_severity(findings):
    counts = {level: 0 for level in SEVERITIES}
    for finding in findings:
        level = finding.get("severity")
        if level in counts:
            counts[level] += 1
    return counts


def dumps(obj, width=100, level=0):
    """JSON with one-space indents, keeping any value whose JSON fits in `width` on one line."""
    flat = json.dumps(obj, ensure_ascii=False)
    pad = " " * level
    if not isinstance(obj, (dict, list)) or not obj or len(flat) <= width:
        return flat
    inner = " " * (level + 1)
    if isinstance(obj, dict):
        items = [f"{inner}{json.dumps(k)}: {dumps(v, width, level + 1)}" for k, v in obj.items()]
        return "{\n" + ",\n".join(items) + "\n" + pad + "}"
    items = [inner + dumps(v, width, level + 1) for v in obj]
    return "[\n" + ",\n".join(items) + "\n" + pad + "]"
