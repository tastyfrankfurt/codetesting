#!/usr/bin/env python3
"""Collect hunter outputs after fan-out: check each planned file exists, parses and validates,
then write the Stage 03 run summary.

Usage:
  python3 skills/hunt-orchestrator/scripts/collect.py <hunt-plan.json> --map <dataflow.json>
      --target targets/<project> [--outdir stages/03-hunt/output] [-o <slug>-hunt-summary.md]

Exit 0 when every planned hunter produced a valid file. Exit 1 lists the hunters to re-run
once (shared/subagent-protocol.md, Collecting results). Never runs target code.
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills" / "hunter-kit" / "scripts"))
from validate_candidates import load, validate  # noqa: E402

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def collect(plan, dmap, target, outdir):
    rows, failed, notes = [], [], []
    for item in plan["hunters"]:
        name = item["hunter"]
        path = Path(outdir, f"{name}-candidates.json")
        if not path.is_file():
            rows.append((name, "missing", Counter(), 0, []))
            failed.append(name)
            continue
        try:
            data = load(path)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            rows.append((name, f"unparseable: {exc}", Counter(), 0, []))
            failed.append(name)
            continue
        errors, warnings = validate(data, dmap, target)
        sev = Counter(f.get("severity") for f in data.get("findings", []))
        status = "ok" if not errors else f"{len(errors)} errors"
        if errors:
            failed.append(name)
        rows.append((name, status, sev, len(data.get("suppressed", []) or []), errors[:3]))
        for note in data.get("notes", []) or []:
            notes.append(f"{name}: {note}")
    return rows, failed, notes


def summary(plan, rows, failed, notes):
    lines = [f"# Hunt summary: {plan.get('target')}", "",
             "| Hunter | Status | " + " | ".join(SEVERITIES) + " | Suppressed |",
             "|--------|--------|" + "---|" * len(SEVERITIES) + "------------|"]
    total = Counter()
    for name, status, sev, supp, _ in rows:
        total.update(sev)
        lines.append(f"| {name} | {status} | " + " | ".join(str(sev.get(s, 0)) for s in SEVERITIES)
                     + f" | {supp} |")
    lines.append("| **total** | | " + " | ".join(str(total.get(s, 0)) for s in SEVERITIES) + " | |")
    lines += ["", "Not run: " + (", ".join(plan.get("skipped", [])) or "none")]
    if failed:
        lines += ["", "## Failures (re-run once, then flag)", ""]
        for name, status, _, _, errors in rows:
            if name in failed:
                lines.append(f"- {name}: {status}" + "".join(f"\n  - {e}" for e in errors))
    lines += ["", "## Cross-hunter notes", ""] + ([f"- {n}" for n in notes] or ["- none"])
    if plan.get("notes"):
        lines += ["", "## Plan notes", ""] + [f"- {n}" for n in plan["notes"]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("plan")
    parser.add_argument("--map", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--outdir", default="stages/03-hunt/output")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    dmap = json.loads(Path(args.map).read_text(encoding="utf-8"))
    rows, failed, notes = collect(plan, dmap, args.target, args.outdir)
    text = summary(plan, rows, failed, notes)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    print(text)
    if failed:
        print("re-run: " + " ".join(failed), file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
