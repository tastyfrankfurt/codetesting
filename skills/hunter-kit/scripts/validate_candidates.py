#!/usr/bin/env python3
"""Check a hunter's candidates file before it is handed to triage.

Usage:
  python3 skills/hunter-kit/scripts/validate_candidates.py <candidates.json>
      [--map <dataflow.json>] [--target <target-root>]

Checks `skills/hunter-kit/rules/candidate-file.md`: required fields, scales, unique ids,
report fields, map ids, target files and lines, the `Pair check:` line of family findings,
confidence caps, sweep findings (`sweep_rules.py`). Exit 0 on no errors. Never runs target code."""
import argparse, json, sys  # noqa: E401
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import families as fam  # noqa: E402
from sweep_rules import sweep_errors  # noqa: E402

REQUIRED = ("id", "hunter", "title", "file", "line", "evidence", "severity", "confidence", "reasoning")
SEVERITIES = {"critical", "high", "medium", "low", "info"}
CONFIDENCES = {"high", "medium", "low"}
SHAPES = {"goodG2B", "goodB2G", "good1", "not-family", "live", "legitimate"}


def load(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return {"findings": data}
    return data


def check_location(where, file, line, target, lines_cache, errors):
    if not target or not file:
        return
    path = Path(target, file)
    if file not in lines_cache:
        lines_cache[file] = (len(path.read_text(encoding="utf-8", errors="replace").splitlines())
                             if path.is_file() else None)
    count = lines_cache[file]
    if count is None:
        errors.append(f"{where}: file {file} not found under target")
    elif isinstance(line, int) and not 1 <= line <= count:
        errors.append(f"{where}: line {line} outside {file} (1..{count})")


def validate(data, dmap=None, target=None):
    """Return (errors, warnings) for one candidates file."""
    errors, warnings, cache = [], [], {}
    table = fam.cwe_families()
    flows = {f.get("id") for f in (dmap or {}).get("flows", [])}
    ids = flows | set(fam.node_index(dmap or {}))
    hunter = data.get("hunter")
    findings = data.get("findings")
    if not isinstance(findings, list):
        return ["top level: 'findings' must be a list"], warnings
    seen = set()
    for pos, item in enumerate(findings):
        where = f"findings[{pos}] {item.get('id', '?')}"
        for key in REQUIRED:
            if key not in item or item[key] in (None, ""):
                errors.append(f"{where}: missing '{key}'")
        if item.get("id") in seen:
            errors.append(f"{where}: duplicate id")
        seen.add(item.get("id"))
        own = item.get("hunter") or hunter
        if hunter and own != hunter:
            errors.append(f"{where}: hunter {own!r} differs from file hunter {hunter!r}")
        if item.get("severity") not in SEVERITIES:
            errors.append(f"{where}: severity {item.get('severity')!r} not in scale")
        if item.get("confidence") not in CONFIDENCES:
            errors.append(f"{where}: confidence {item.get('confidence')!r} not in scale")
        line = item.get("line")
        if not isinstance(line, int) or line < 1:
            errors.append(f"{where}: line must be a positive integer")
        end = item.get("end_line")
        if end is not None and (not isinstance(end, int) or (isinstance(line, int) and end < line)):
            errors.append(f"{where}: end_line must be an integer >= line")
        check_location(where, item.get("file"), line, target, cache, errors)
        flow = item.get("flow")
        if flow and dmap is not None and flow not in flows:
            errors.append(f"{where}: flow {flow!r} not in the data-flow map")
        if flow == "":
            errors.append(f"{where}: leave 'flow' out when there is none")
        for ref in item.get("covers", []) or []:
            if dmap is not None and ref not in ids:
                errors.append(f"{where}: covers {ref!r}, not an id in the data-flow map")
        path = item.get("flow_path")
        steps_ok = isinstance(path, list) and all(isinstance(s, dict) and "file" in s and isinstance(s.get("line"), int) for s in path)
        if path is not None and not steps_ok:
            errors.append(f"{where}: flow_path must be a list of {{file, line, note}}")
        for step in path if steps_ok else []:
            check_location(f"{where} flow_path", step["file"], step["line"], target, cache, errors)
        cwe = item.get("cwe", "")
        if str(own).startswith("sweep"):
            errors += sweep_errors(item, where, table)
        elif own not in fam.ALWAYS:
            if not cwe:
                errors.append(f"{where}: CWE family findings need a 'cwe'")
            elif own and own not in fam.families_for(cwe, None, table)[0]:
                warnings.append(f"{where}: {cwe} is not listed for family {own}; say why in reasoning")
            if "Pair check:" not in str(item.get("reasoning", "")):
                errors.append(f"{where}: reasoning lacks the 'Pair check:' line (rules/pair-verdict.md)")
            if item.get("confidence") == "high" and not (flow or path):
                errors.append(f"{where}: high confidence needs 'flow' or 'flow_path'")
            if own and fam.knowledge_file(own) is None and item.get("confidence") == "high":
                errors.append(f"{where}: no knowledge/cwe/{own}/ yet, cap confidence at medium")
        if cwe and fam.norm_cwe(cwe) != cwe:
            errors.append(f"{where}: write cwe as 'CWE-<n>', got {cwe!r}")
    for pos, item in enumerate(data.get("suppressed", []) or []):
        where = f"suppressed[{pos}]"
        if item.get("shape") not in SHAPES:
            errors.append(f"{where}: shape must be one of {sorted(SHAPES)}")
        if not item.get("reason"):
            errors.append(f"{where}: missing 'reason'")
        check_location(where, item.get("file"), item.get("line"), target, cache, errors)
    if dmap is not None and hunter in fam.family_names():
        warnings += coverage(data, dmap, hunter)
    if not findings and not data.get("suppressed") and not data.get("notes"):
        warnings.append("empty file: add a note saying what was checked")
    return errors, warnings


def coverage(data, dmap, hunter):
    """Warn about worklist ids that no finding, suppression or note accounts for."""
    from select_flows import build, _mentions
    work = build(dmap, hunter)
    wanted = [f["flow"]["id"] for f in work["flows"]] + [n["id"] for n in work["lone_nodes"]]
    text = json.dumps(data)
    return [f"worklist id {i} is not in any finding, suppressed ref or note" for i in wanted
            if not _mentions(text, i)]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("candidates")
    parser.add_argument("--map")
    parser.add_argument("--target")
    args = parser.parse_args()
    dmap = json.loads(Path(args.map).read_text(encoding="utf-8")) if args.map else None
    errors, warnings = validate(load(args.candidates), dmap, args.target)
    for msg in warnings:
        print(f"WARN  {msg}")
    for msg in errors:
        print(f"ERROR {msg}")
    if not errors:
        print(f"OK    {args.candidates}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
