#!/usr/bin/env python3
"""Choose the hunters for a target from its data-flow map, with a reason and a brief for each.

Usage:
  python3 skills/hunt-orchestrator/scripts/plan_hunters.py <map.json> --target targets/<project>
      [-o stages/03-hunt/output/<slug>-hunt-plan.json]

Follows "Choosing hunters from the map" in knowledge/juliet/cwe-taxonomy.md: every cwe_hints
value on sources, sinks, external calls and unreached nodes is looked up in the family
table; each family with a hit runs; dead-code, malicious-code and external-calls always run;
entry-point families (access-control) run when the map has reachable entry points;
a CWE the table lacks goes to the closest family by sink kind, with a note. Each planned
hunter gets the four-item brief from shared/subagent-protocol.md. Prints a markdown table.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills" / "hunter-kit" / "scripts"))
import families as fam  # noqa: E402

SECTIONS = ("sources", "sinks", "external_calls", "unreached")


def plan(dmap, map_path, target):
    table = fam.cwe_families()
    reasons, notes = {}, []
    for section in SECTIONS:
        for node in dmap.get(section, []):
            for hint in node.get("cwe_hints", []) or []:
                found, how = fam.families_for(hint, node.get("kind"), table)
                if how == "none":
                    notes.append(f"{hint} on {node.get('id')} maps to no family; research should place it")
                    continue
                if how != "table":
                    notes.append(f"{fam.norm_cwe(hint)} on {node.get('id')} is not in the taxonomy table; "
                                 f"placed in {', '.join(found)} by {how}")
                for name in found:
                    reasons.setdefault(name, []).append(f"{fam.norm_cwe(hint)} on {node.get('id')}")
            if section == "sinks":
                for name in fam.kind_families().get(node.get("kind"), []):
                    reasons.setdefault(name, []).append(f"sink kind {node.get('kind')} on {node.get('id')}")
    reachable = [e for e in dmap.get("entry_points", []) if e.get("kind") in fam.REACHABLE_ENTRY_KINDS]
    if reachable:
        for name in fam.ENTRY_FAMILIES:
            reasons.setdefault(name, []).insert(0, f"{len(reachable)} reachable entry points to compare")
    for name in fam.ALWAYS:
        reasons.setdefault(name, []).insert(0, "always runs")
    order = fam.family_names()
    hunters = []
    for name in sorted(reasons, key=lambda n: order.index(n) if n in order else len(order)):
        context = fam.hunter_context(name)
        know = fam.knowledge_file(name)
        uniq = list(dict.fromkeys(reasons[name]))
        hunters.append({
            "hunter": name,
            "reasons": uniq[:12] + ([f"... and {len(uniq) - 12} more"] if len(uniq) > 12 else []),
            "knowledge": str(know.relative_to(ROOT)) if know else None,
            "brief": {
                "context": str(context.relative_to(ROOT)) if context else None,
                "map": map_path,
                "target": target,
                "output": f"stages/03-hunt/output/{name}-candidates.json",
            },
        })
        if not context:
            notes.append(f"{name}: no hunter folder; copy hunters/_cwe-family-template/ first")
        elif not know and name not in fam.ALWAYS:
            notes.append(f"{name}: knowledge/cwe/{name}/ not written; hunter uses its interim table")
    skipped = [n for n in order if n not in reasons]
    return {"target": dmap.get("target"), "hunters": hunters, "skipped": skipped,
            "notes": list(dict.fromkeys(notes))}


def markdown(result):
    lines = [f"# Hunt plan: {result['target']}", "", "| Hunter | Why | Knowledge |",
             "|--------|-----|-----------|"]
    for item in result["hunters"]:
        know = item["knowledge"] or "interim table"
        lines.append(f"| {item['hunter']} | {'; '.join(item['reasons'][:4])} | {know} |")
    lines += ["", "Not run (no hint): " + (", ".join(result["skipped"]) or "none")]
    if result["notes"]:
        lines += ["", "## Notes", ""] + [f"- {n}" for n in result["notes"]]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("map")
    parser.add_argument("--target", required=True, help="target root as hunters should see it")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()
    dmap = json.loads(Path(args.map).read_text(encoding="utf-8"))
    result = plan(dmap, args.map, args.target)
    if args.output:
        Path(args.output).write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(markdown(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
