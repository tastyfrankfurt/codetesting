#!/usr/bin/env python3
"""Cut a hunter's worklist out of the data-flow map.

Usage:
  python3 skills/hunter-kit/scripts/select_flows.py <map.json> <family> [-o worklist.json]

A flow is picked when its SINK maps to the family (by cwe_hints or sink kind). Source hints
are ignored for picking, because the mapper copies every reached sink's hints onto the
source. Nodes that map to the family but sit on no picked flow are listed as `lone_nodes`:
each one is either a goodG2B case (trusted input only), a flow the mapper missed, or a
non-taint weakness (hard-coded key, missing free). The hunter decides which.
Reads JSON only. Never opens or runs target code.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import families as fam  # noqa: E402

MALICIOUS_KINDS = {"os-command", "code-eval", "download-exec", "credential-use", "file-path",
                   "reflection", "library-load", "deserialise", "socket-connect", "http-request"}
EXTERNAL_KINDS = {"http-request", "socket-connect", "download-exec"}


def picks_node(family, section, node, table):
    kind = node.get("kind")
    if family == "dead-code":
        return section == "unreached"
    if family == "external-calls":
        return section == "external_calls" or (section == "sinks" and kind in EXTERNAL_KINDS)
    if family == "malicious-code":
        return section in ("external_calls", "unreached") or (
            section == "sinks" and kind in MALICIOUS_KINDS)
    if section not in ("sinks", "external_calls", "unreached"):
        return False
    return family in fam.node_families(node, table)


def build(dmap, family):
    table = fam.cwe_families()
    index = fam.node_index(dmap)
    picked_nodes = {nid for nid, (sec, node) in index.items() if picks_node(family, sec, node, table)}
    flows, on_flow = [], set()
    for flow in dmap.get("flows", []):
        sink = flow.get("sink")
        if sink not in picked_nodes:
            continue
        on_flow.update([sink, flow.get("source")] + list(flow.get("sanitisers", [])))
        flows.append({
            "flow": flow,
            "source": index.get(flow.get("source"), (None, None))[1],
            "sink": index.get(sink, (None, None))[1],
            "sanitisers": [index[s][1] for s in flow.get("sanitisers", []) if s in index],
        })
    lone = [dict(index[nid][1], section=index[nid][0]) for nid in sorted(picked_nodes)
            if nid not in on_flow]
    ids = picked_nodes | on_flow
    notes = [n for n in dmap.get("notes", []) if any(_mentions(n, i) for i in ids)]
    know = fam.knowledge_file(family)
    nodes = [f["sink"] for f in flows if f["sink"]] + lone
    out = {
        "family": family,
        "target": dmap.get("target"),
        "knowledge": knowledge_plan(family, know, nodes),
        "flows": flows,
        "lone_nodes": lone,
        "map_notes": notes,
    }
    if family == "dead-code" or family in fam.ENTRY_FAMILIES:
        out["entry_points"] = dmap.get("entry_points", [])
    if not know and family not in fam.ALWAYS:
        out["knowledge_gap"] = (f"knowledge/cwe/{family}/ is not written yet. Use the "
                                "hunter's interim table and cap confidence at medium.")
    return out


def knowledge_plan(family, know, nodes):
    """Index plus the sub-files whose CWEs or sink kinds match a worklist node. When nothing
    matches, every sub-file the family owns is loaded, and the plan says so."""
    if not know:
        return None
    rows = fam.subfiles(family)
    load = {}
    for node in nodes:
        hints = {fam.norm_cwe(h) for h in node.get("cwe_hints", []) or []}
        by_cwe = [(r, sorted(hints & r["cwes"])) for r in rows if hints & r["cwes"]]
        by_kind = [(r, [node.get("kind")]) for r in rows if node.get("kind") in r["kinds"]]
        general = [(r, w) for r, w in by_kind if not r["cwes"]]  # rows with no CWE, e.g. inventory
        for row, why in (by_cwe + general) if by_cwe else by_kind:  # CWE beats kind
            load.setdefault(row["path"], []).append(f"{node.get('id')}: {', '.join(why)}")
    plan = {"index": str(know.relative_to(fam.ROOT)), "load": load, "fallback": False}
    if not load:
        plan["load"] = {r["path"]: ["no node matched; family-owned sub-file"] for r in rows
                        if r["owner"] == family}
        plan["fallback"] = True
    plan["skip"] = [r["path"] for r in rows if r["path"] not in plan["load"]]
    return plan


def _mentions(text, node_id):
    """True when node_id appears in text as a whole token (snk-1 must not match snk-10)."""
    start = text.find(node_id)
    while start != -1:
        end = start + len(node_id)
        if not text[end:end + 1].isdigit():
            return True
        start = text.find(node_id, end)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("map")
    parser.add_argument("family")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()
    known = fam.family_names()
    if args.family not in known:
        print(f"unknown family {args.family!r}; known: {', '.join(known)}", file=sys.stderr)
        return 2
    dmap = json.loads(Path(args.map).read_text(encoding="utf-8"))
    out = build(dmap, args.family)
    text = json.dumps(out, indent=1)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    know = out["knowledge"]
    print(f"{args.family}: {len(out['flows'])} flows, {len(out['lone_nodes'])} lone nodes; ids: "
          + ", ".join([f["flow"]["id"] for f in out["flows"]] + [n["id"] for n in out["lone_nodes"]]),
          file=sys.stderr)
    if know:
        print("load: " + ", ".join([know["index"]] + list(know["load"])), file=sys.stderr)
    else:
        print("load: interim table in the hunter CONTEXT.md (knowledge gap)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
