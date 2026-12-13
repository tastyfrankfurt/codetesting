#!/usr/bin/env python3
"""Validate a data-flow map against shared/dataflow-map-format.md.

Checks shape, unique ids, flow references, file and line locations inside the target,
and that `kind` and `pattern` values come from the knowledge/juliet vocabulary.
Vocabulary is read from the knowledge files, so it stays in one place.

Usage:
  python3 validate_map.py <map.json> [--target ROOT] [--seed]
Exit 0 when no errors (warnings allowed), 1 otherwise. --seed allows the `index` key.
"""
import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
LISTS = ("entry_points", "sources", "sinks", "sanitisers", "flows", "external_calls",
         "unreached", "notes")
NODE_LISTS = ("sources", "sinks", "sanitisers", "external_calls", "unreached")
NODE_KEYS = ("id", "kind", "file", "line", "function", "expr")
CONFIDENCE = {"high", "medium", "low"}
ROW_IDS = re.compile(r"^\|\s*(`[^|]+)\|", re.M)
TICKED = re.compile(r"`([a-z0-9-]+)`")
EXTRA_KINDS = {"unreferenced-function", "unreachable-branch", "url-literal", "install-hook"}


def vocab(path):
    """Backticked ids in the first column of every table in a knowledge file."""
    if not path.is_file():
        return set()
    text = path.read_text(encoding="utf-8")
    return {tid for cell in ROW_IDS.findall(text) for tid in TICKED.findall(cell)}


def check_location(item, where, target, cache, errors):
    rel, line = item.get("file"), item.get("line")
    if not isinstance(rel, str) or not isinstance(line, int) or line < 1:
        errors.append(f"{where}: needs a file and a positive integer line")
        return
    if target is None:
        return
    if rel not in cache:
        path = (target / rel).resolve()
        ok = path.is_file() and target.resolve() in path.parents
        cache[rel] = path.read_text(encoding="utf-8", errors="replace").count("\n") + 1 if ok else 0
    if cache[rel] == 0:
        errors.append(f"{where}: file {rel} not found under the target")
    elif line > cache[rel]:
        errors.append(f"{where}: line {line} is past the end of {rel} ({cache[rel]} lines)")


def validate(data, target=None, seed=False, knowledge=REPO / "knowledge" / "juliet"):
    errors, warnings, cache, ids = [], [], {}, {}
    kinds = vocab(knowledge / "source-sink-kinds.md") | EXTRA_KINDS
    patterns = vocab(knowledge / "flow-patterns.md")
    if len(kinds) == len(EXTRA_KINDS) or not patterns:
        warnings.append("knowledge vocabulary not found, kind and pattern checks skipped")
    allowed = set(LISTS) | {"target", "languages"} | ({"index"} if seed else set())
    for key in sorted(set(data) - allowed):
        (warnings if key == "index" else errors).append(f"unknown top-level key '{key}'")
    if not isinstance(data.get("target"), str):
        errors.append("target must be a string slug")
    for key in LISTS + ("languages",):
        if not isinstance(data.get(key), list):
            errors.append(f"{key} must be a list")
            data[key] = []
    for item in data["entry_points"]:
        ids.setdefault(item.get("id"), []).append("entry_points")
        check_location(item, f"entry {item.get('id')}", target, cache, errors)
    for key in NODE_LISTS:
        for item in data[key]:
            where = f"{key} {item.get('id')}"
            ids.setdefault(item.get("id"), []).append(key)
            missing = [k for k in NODE_KEYS if k not in item]
            if missing:
                errors.append(f"{where}: missing {', '.join(missing)}")
            if not isinstance(item.get("cwe_hints", []), list):
                errors.append(f"{where}: cwe_hints must be a list")
            if len(kinds) > len(EXTRA_KINDS) and item.get("kind") not in kinds:
                warnings.append(f"{where}: kind '{item.get('kind')}' not in source-sink-kinds.md")
            check_location(item, where, target, cache, errors)
    by_list = {key: {i.get("id") for i in data[key]} for key in NODE_LISTS}
    for flow in data["flows"]:
        where = f"flow {flow.get('id')}"
        ids.setdefault(flow.get("id"), []).append("flows")
        if flow.get("source") not in by_list["sources"]:
            errors.append(f"{where}: source '{flow.get('source')}' is not a source id")
        if flow.get("sink") not in by_list["sinks"] | by_list["external_calls"]:
            errors.append(f"{where}: sink '{flow.get('sink')}' is not a sink id")
        for san in flow.get("sanitisers", []):
            if san not in by_list["sanitisers"]:
                errors.append(f"{where}: sanitiser '{san}' is not a sanitiser id")
        if flow.get("confidence") not in CONFIDENCE:
            errors.append(f"{where}: confidence must be high, medium or low")
        if patterns and flow.get("pattern") not in patterns:
            warnings.append(f"{where}: pattern '{flow.get('pattern')}' not in flow-patterns.md")
        path = flow.get("path")
        if not isinstance(path, list) or len(path) < 1:
            errors.append(f"{where}: path must list at least one hop")
        for n, hop in enumerate(path or [], 1):
            check_location(hop, f"{where} hop {n}", target, cache, errors)
    for tid, where in ids.items():
        if tid is None:
            errors.append(f"an item in {where[0]} has no id")
        elif len(where) > 1:
            errors.append(f"id {tid} used {len(where)} times ({', '.join(where)})")
    return errors, warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("map", type=Path)
    parser.add_argument("--target", type=Path)
    parser.add_argument("--seed", action="store_true")
    args = parser.parse_args()
    try:
        data = json.loads(args.map.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.exit(f"ERROR cannot read map: {exc}")
    errors, warnings = validate(data, args.target, args.seed)
    for msg in warnings:
        print(f"WARN  {msg}")
    for msg in errors:
        print(f"ERROR {msg}")
    print(f"{'FAIL' if errors else 'OK'}    {len(errors)} errors, {len(warnings)} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
