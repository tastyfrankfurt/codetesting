#!/usr/bin/env python3
"""Add sweep agents to a Stage 03 hunt plan, one per chunk, under a chunk budget.

Usage:
  python3 skills/code-sweep/scripts/plan_sweep.py stages/03-hunt/output/<slug>-hunt-plan.json
      stages/03-hunt/output/<slug>-sweep-chunks.json [--max-chunks 8]

Each chunk becomes a plan entry `sweep-chunk-NN` whose brief adds a fifth item, the chunk,
so `rules/fan-out.md`, `collect.py` and `dedupe.py` treat it like any hunter. Chunks past
the budget are listed in the plan's `skipped` and `notes`, so the report can say what the
sweep did not read. Re-running replaces earlier sweep entries. Standard library only.
"""
import argparse
import json
import sys
from pathlib import Path

CONTEXT = "stages/03-hunt/hunters/sweep/CONTEXT.md"


def add(plan, chunks, chunks_path, max_chunks):
    plan["hunters"] = [h for h in plan["hunters"] if not h["hunter"].startswith("sweep")]
    plan["skipped"] = [s for s in plan.get("skipped", []) if not s.startswith("sweep")]
    notes = [n for n in plan.get("notes", []) if not n.startswith("sweep")]
    first = next(iter(plan["hunters"]), {}).get("brief", {})
    for pos, chunk in enumerate(chunks["chunks"]):
        name = "sweep-" + chunk["id"]
        if pos >= max_chunks:
            plan["skipped"].append(name)
            continue
        files = ", ".join(f["file"] for f in chunk["files"][:3]) + (" ..." if len(chunk["files"]) > 3 else "")
        plan["hunters"].append({
            "hunter": name,
            "reasons": [f"{chunk['language']} chunk, {chunk['lines']} lines, "
                        f"{chunk['unmapped_lines']} not on the map: {files}"],
            "knowledge": "knowledge/aixcc/context-gathering.md",
            "brief": {"context": CONTEXT, "map": first.get("map"), "target": first.get("target"),
                      "output": f"stages/03-hunt/output/{name}-candidates.json",
                      "chunk": f"{chunks_path}#{chunk['id']}"}})
    left = len(chunks["chunks"]) - min(max_chunks, len(chunks["chunks"]))
    if left:
        notes.append(f"sweep: {left} chunks over the budget of {max_chunks} were not read")
    if chunks.get("excluded") not in (None, "none"):
        notes.append(f"sweep: excluded {chunks['excluded']} paths; check the filter against the tree")
    plan["notes"] = notes
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("plan")
    parser.add_argument("chunks")
    parser.add_argument("--max-chunks", type=int, default=8)
    args = parser.parse_args()
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    chunks = json.loads(Path(args.chunks).read_text(encoding="utf-8"))
    plan = add(plan, chunks, args.chunks, args.max_chunks)
    Path(args.plan).write_text(json.dumps(plan, indent=1) + "\n", encoding="utf-8")
    swept = [h["hunter"] for h in plan["hunters"] if h["hunter"].startswith("sweep")]
    print(f"{len(swept)} sweep agents added to {args.plan}: {', '.join(swept) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
