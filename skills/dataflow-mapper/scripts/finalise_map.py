#!/usr/bin/env python3
"""Finalise a working map: merge fragments, fill hints, drop the seed index, validate,
then write the JSON map and its markdown summary.

Usage:
  python3 finalise_map.py <working.json> --target ROOT -o <slug>-dataflow.json
                          [--merge fragment.json ...]

A fragment is a JSON object holding any of the map's list keys (for example the
`flows` and `notes` one tracing agent produced). Its lists are appended in order.
Source cwe_hints gain the hints of every sink their flows reach (hints are only added).
The summary is written beside the output as <slug>-dataflow.md.
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from validate_map import LISTS, validate  # noqa: E402


def dump_map(data, indent=" "):
    """JSON with one list item per line: easy to grep, diff and cite by line."""
    out = ["{"]
    for i, (key, val) in enumerate(data.items()):
        comma = "," if i < len(data) - 1 else ""
        if isinstance(val, list) and val:
            out.append(f'{indent}"{key}": [')
            out += [f"{indent}  {json.dumps(x)}{',' if j < len(val) - 1 else ''}"
                    for j, x in enumerate(val)]
            out.append(f"{indent}]{comma}")
        elif isinstance(val, dict) and val:
            inner = dump_map(val, indent + "  ").splitlines()
            out += [f'{indent}"{key}": {inner[0]}'] + inner[1:-1] + [f"{indent}}}{comma}"]
        else:
            out.append(f'{indent}"{key}": {json.dumps(val)}{comma}')
    return "\n".join(out + ["}"]) + "\n"


def merge(data, fragment):
    for key in LISTS:
        data.setdefault(key, []).extend(fragment.get(key, []))


def fill_source_hints(data):
    sinks = {n["id"]: n for n in data["sinks"] + data["external_calls"]}
    sources = {n["id"]: n for n in data["sources"]}
    for flow in data["flows"]:
        src, snk = sources.get(flow.get("source")), sinks.get(flow.get("sink"))
        if src and snk:
            src["cwe_hints"] = sorted(set(src.get("cwe_hints", [])) | set(snk.get("cwe_hints", [])))


def loc(node):
    return f"`{node['file']}:{node['line']}`" if node else "?"


def summary(data):
    nodes = {n["id"]: n for k in ("sources", "sinks", "sanitisers", "external_calls")
             for n in data[k]}
    out = [f"# Data-flow map summary: {data['target']}", "",
           f"Languages: {', '.join(data['languages']) or 'none'}", "", "## Counts", "",
           "| Section | Count | Kinds |", "|---------|-------|-------|"]
    for key in ("entry_points", "sources", "sinks", "sanitisers", "flows",
                "external_calls", "unreached"):
        field = "pattern" if key == "flows" else "kind"
        kinds = Counter(item.get(field, "?") for item in data[key])
        top = ", ".join(f"{k} {v}" for k, v in kinds.most_common(6))
        out.append(f"| {key} | {len(data[key])} | {top} |")
    out += ["", "## Flows", ""]
    if data["flows"]:
        out += ["| Id | Source | Sink | Pattern | Sanitisers | Confidence |",
                "|----|--------|------|---------|------------|------------|"]
    for flow in data["flows"]:
        src, snk = nodes.get(flow["source"]), nodes.get(flow["sink"])
        sans = ", ".join(nodes[s]["kind"] for s in flow.get("sanitisers", []) if s in nodes)
        out.append(f"| {flow['id']} | {src['kind'] if src else '?'} {loc(src)} | "
                   f"{snk['kind'] if snk else '?'} {loc(snk)} | {flow.get('pattern')} | "
                   f"{sans or 'none'} | {flow.get('confidence')} |")
    if not data["flows"]:
        out.append("No source reaches a sink.")
    hints = Counter(h for n in data["sinks"] + data["sources"] for h in n.get("cwe_hints", []))
    out += ["", "## Hunter hints", "", ", ".join(f"{h} ({c})" for h, c in sorted(hints.items()))
            or "none", "", "## External calls", ""]
    out += [f"- {n['kind']} {loc(n)} in `{n['function']}`: `{n['expr'][:80]}`"
            for n in data["external_calls"]] or ["None found."]
    out += ["", "## Unreached", ""]
    out += [f"- `{n['function']}` {loc(n)} ({n['kind']})" for n in data["unreached"]] or ["None."]
    out += ["", "## Notes and gaps", ""] + [f"- {n}" for n in data["notes"]]
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("working", type=Path)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("-o", "--out", type=Path, required=True)
    parser.add_argument("--merge", type=Path, nargs="*", default=[])
    args = parser.parse_args()
    data = json.loads(args.working.read_text(encoding="utf-8"))
    for frag in args.merge:
        merge(data, json.loads(frag.read_text(encoding="utf-8")))
    data.pop("index", None)
    data["notes"] = [n for n in data.get("notes", []) if not str(n).startswith("SEED:")]
    fill_source_hints(data)
    errors, warnings = validate(data, args.target)
    for msg in warnings:
        print(f"WARN  {msg}")
    for msg in errors:
        print(f"ERROR {msg}")
    if errors:
        print(f"FAIL    {len(errors)} errors, map not written. Fix the working file and rerun.")
        return 1
    args.out.write_text(dump_map(data), encoding="utf-8")
    args.out.with_suffix(".md").write_text(summary(data), encoding="utf-8")
    print(f"OK      wrote {args.out} and {args.out.with_suffix('.md').name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
