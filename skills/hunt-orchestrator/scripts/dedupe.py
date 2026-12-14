#!/usr/bin/env python3
"""Merge every hunter's candidates into duplicate groups for Stage 04 triage.

Usage:
  python3 skills/hunt-orchestrator/scripts/dedupe.py stages/03-hunt/output/*-candidates.json
      [-o stages/04-triage/output/<slug>-triage-seed.json]

Rules (skills/hunt-orchestrator/rules/dedupe-triage.md):
  duplicate  same file, same sink line and the same CWE, from any hunters. One group.
  related    overlapping lines in the same file with a different CWE (an inventory item and
             a CWE-319 on one call; an injection sink inside a dead function). Separate groups
             that point at each other, so triage can rate them together.
The group's `primary` is the member with the highest severity, then confidence, then the
hunter that owns the sink kind. Nothing is dropped: every candidate id lands in one group.
"""
import argparse
import json
import sys
from pathlib import Path

SEV = ["critical", "high", "medium", "low", "info"]
CONF = ["high", "medium", "low"]
# Sink owners win ties: a family hunter's view of a sink beats an inventory hunter's,
# and any hunter's view beats the map-independent sweep's (rank 4).
OWNER_RANK = {"external-calls": 2, "dead-code": 3, "malicious-code": 1}


def load_all(paths):
    cands, suppressed, notes, target = [], [], [], None
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        data = {"findings": data} if isinstance(data, list) else data
        target = target or data.get("target")
        hunter = data.get("hunter") or Path(path).name.replace("-candidates.json", "")
        for item in data.get("findings", []):
            cands.append(dict(item, hunter=item.get("hunter") or hunter))
        suppressed += [dict(s, hunter=hunter) for s in data.get("suppressed", []) or []]
        notes += [f"{hunter}: {n}" for n in data.get("notes", []) or []]
    return target, cands, suppressed, notes


def rank(item):
    return (SEV.index(item.get("severity")) if item.get("severity") in SEV else 9,
            CONF.index(item.get("confidence")) if item.get("confidence") in CONF else 9,
            OWNER_RANK.get(item.get("hunter"), 4 if str(item.get("hunter")).startswith("sweep") else 0),
            item.get("id", ""))


def span(item):
    start = item.get("line") or 0
    return start, max(start, item.get("end_line") or start)


def group(cands):
    buckets = {}
    for item in cands:
        key = (item.get("file"), item.get("line"), item.get("cwe") or f"none:{item['hunter']}:{item.get('id')}")
        buckets.setdefault(key, []).append(item)
    groups = []
    for num, (key, members) in enumerate(sorted(buckets.items(), key=lambda kv: (str(kv[0][0]), kv[0][1] or 0)), 1):
        members.sort(key=rank)
        groups.append({"group": f"g-{num:03d}", "file": key[0], "line": key[1],
                       "cwe": members[0].get("cwe", ""), "primary": members[0]["id"],
                       "merged_from": [m["id"] for m in members], "hunters": sorted({m["hunter"] for m in members}),
                       "related": [], "candidates": members})
    for a in groups:
        a_lo, a_hi = min(span(m)[0] for m in a["candidates"]), max(span(m)[1] for m in a["candidates"])
        for b in groups:
            if a is b or a["file"] != b["file"]:
                continue
            b_lo, b_hi = min(span(m)[0] for m in b["candidates"]), max(span(m)[1] for m in b["candidates"])
            if a_lo <= b_hi and b_lo <= a_hi:
                a["related"].append(b["group"])
    return groups


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("files", nargs="+")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()
    target, cands, suppressed, notes = load_all(args.files)
    ids = [c.get("id") for c in cands]
    clash = sorted({i for i in ids if ids.count(i) > 1})
    if clash:
        print(f"ERROR duplicate candidate ids across hunters: {', '.join(clash)}", file=sys.stderr)
        return 1
    groups = group(cands)
    out = {"target": target, "groups": groups, "suppressed": suppressed, "notes": notes}
    text = json.dumps(out, indent=1)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    merged = sum(1 for g in groups if len(g["merged_from"]) > 1)
    print(f"{len(cands)} candidates -> {len(groups)} groups ({merged} merged, "
          f"{sum(1 for g in groups if g['related'])} with related groups), {len(suppressed)} suppressed",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
