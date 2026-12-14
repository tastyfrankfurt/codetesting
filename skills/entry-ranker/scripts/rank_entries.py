#!/usr/bin/env python3
"""Rank a target's web entry points by exposure, input surface, sink reach and usage hints.

Reads the data-flow map and the target as text. Runs nothing from the target.

Usage:
  python3 rank_entries.py <map.json> --target <root> [--by combined|usage|risk]
      [--access-log FILE] [--openapi FILE] [--top N] -o <slug>-entry-ranking.json

Writes the JSON ranking and a Markdown table next to it (same name, .md).
"""
import argparse
import json
from pathlib import Path

import route_lib as rl
import span_lib
from usage_lib import Usage

HERE = Path(__file__).resolve().parent
WEB_KINDS = {"http-route", "serverless"}


def sink_reach(target, span, name, nodes, flows, weights):
    """Sink kinds the handler reaches: its own body, one-hop callees and mapped flows."""
    callees = target.callees(span, name) if span else []
    own = span_lib.nodes_in([span], nodes) if span else []
    deep = span_lib.nodes_in(callees, nodes)
    by_id = {n["id"]: n for n in nodes}
    for flow in flows:
        hops = [{"file": h.get("file"), "line": h.get("line", 0)} for h in flow.get("path", [])]
        if span and span_lib.nodes_in([span], hops) and flow.get("sink") in by_id:
            own.append(by_id[flow["sink"]])
    kinds, ids, score = {}, [], 0.0
    for node, factor in [(n, 1.0) for n in own] + [(n, weights["callee_factor"]) for n in deep]:
        if node["id"] in ids:
            continue
        ids.append(node["id"])
        kind = span_lib.sub_kind(node)
        value = weights["sink_kind"].get(kind, 0) * factor
        kinds[kind] = max(kinds.get(kind, 0), value)
    score = min(sum(kinds.values()), weights["sink_cap"])
    return sorted(kinds), ids, round(score, 2), [c["name"] + "@" + c["file"] for c in callees]


def apply_mounts(rows):
    """Drop `use(prefix, router)` rows and prefix routes in the router's file with their path."""
    mounts = [r for r in rows if r["mount"]]
    for row in rows:
        stem = Path(row["file"]).stem.lower()
        for mount in mounts:
            if row is not mount and stem and stem in mount["handler"]["name"].lower():
                row["path"] = mount["path"].rstrip("/") + ("" if row["path"] == "/" else row["path"])
                row["mounted_at"] = mount["entry_id"]
    return [r for r in rows if not r["mount"]], [
        {"entry_id": m["entry_id"], "path": m["path"], "router": m["handler"]["name"]} for m in mounts]


def rank(map_path, root, by="combined", access_log=None, openapi=None):
    weights = json.loads((HERE / "weights.json").read_text(encoding="utf-8"))
    dmap = json.loads(Path(map_path).read_text(encoding="utf-8"))
    target = span_lib.Target(root)
    usage = Usage(root, weights, access_log, openapi)
    nodes = dmap.get("sinks", []) + dmap.get("external_calls", [])
    rows = []
    for entry in dmap.get("entry_points", []):
        if entry.get("kind") not in WEB_KINDS:
            continue
        lines = target.lines.get(entry["file"], [])
        if target.in_block_comment(entry["file"], entry["line"]):
            continue
        route = rl.parse_route(lines, entry["line"])
        if route["method"] == "USE" and not route["inline"] and not route["middleware"]:
            route["mount"] = True
        span, name = target.handler_span(entry, route)
        body = target.text(span) if span else ""
        auth, evidence = rl.auth_level(route, target.global_auth(entry["file"], entry["line"]), body)
        if not span:
            auth, evidence = "unknown", "handler not resolved"
        inputs = rl.params(route, body)
        kinds, ids, sink_score, callees = sink_reach(target, span, name, nodes,
                                                     dmap.get("flows", []), weights)
        input_score = min(len(inputs) * weights["input_per_param"], weights["input_cap"])
        changes = any(v in rl.STATE_CHANGING for v in route["method"].split(","))
        risk = sink_score + input_score + (weights["state_changing"] if changes else 0)
        use_score, hints = usage.score(route["method"], route["path"], entry["file"])
        mult = weights["exposure"][auth]
        rows.append({
            "entry_id": entry["id"], "method": route["method"] or "?", "path": route["path"],
            "file": entry["file"], "line": entry["line"], "mount": route.get("mount", False),
            "handler": dict(span, name=name) if span else {"name": name},
            "auth": auth, "auth_evidence": evidence, "middleware": route["middleware"],
            "params": inputs, "sink_kinds": kinds, "sink_ids": ids, "callees": callees[:12],
            "usage": hints,
            "scores": {"risk": round(risk, 2), "usage": use_score, "exposure": mult,
                       "combined": round((risk + use_score) * mult, 2)}})
    rows, mounts = apply_mounts(rows)
    key = {"combined": "combined", "usage": "usage", "risk": "risk"}[by]
    rows.sort(key=lambda r: (-r["scores"][key], -r["scores"]["combined"], r["file"], r["line"]))
    for num, row in enumerate(rows, 1):
        row["rank"] = num
    return {"target": dmap.get("target", ""), "by": by, "weights": "skills/entry-ranker/scripts/weights.json",
            "access_log": bool(access_log), "openapi": bool(openapi), "mounts": mounts, "entries": rows}


def to_markdown(result, top):
    out = [f"# Entry-point ranking: {result['target']}", "",
           f"Sorted by `{result['by']}`. Access log: {'yes' if result['access_log'] else 'no'}. "
           f"OpenAPI: {'yes' if result['openapi'] else 'no'}. Scores are hints; see "
           "`skills/entry-ranker/rules/scoring.md`.", "",
           "| # | Route | Auth | Inputs | Sink kinds | Usage | Risk | Score | Handler |",
           "|---|-------|------|--------|------------|-------|------|-------|---------|"]
    for row in result["entries"][:top]:
        u = row["usage"]
        use = f"{u['frontend_refs']}+{u['layout_refs']}L" + (f", {u['log_hits']} hits" if u["log_hits"] else "")
        handler = row["handler"]
        where = f"{handler.get('file', '?')}:{handler.get('line', '?')}"
        params = ", ".join(p["name"] for p in row["params"][:5]) or "-"
        out.append(f"| {row['rank']} | `{row['method']} {row['path'] or '?'}` | {row['auth']} | {params} | "
                   f"{', '.join(row['sink_kinds']) or '-'} | {use} | {row['scores']['risk']} | "
                   f"{row['scores']['combined']} | `{handler['name']}` {where} |")
    out += ["", "Usage column: frontend references + references in shared layouts (L).", ""]
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("map")
    ap.add_argument("--target", required=True)
    ap.add_argument("--by", choices=["combined", "usage", "risk"], default="combined")
    ap.add_argument("--access-log")
    ap.add_argument("--openapi")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("-o", "--out", required=True)
    args = ap.parse_args()
    result = rank(args.map, args.target, args.by, args.access_log, args.openapi)
    out = Path(args.out)
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text(to_markdown(result, args.top), encoding="utf-8")
    print(f"ranked {len(result['entries'])} web entry points -> {out}")
    for row in result["entries"][:5]:
        print(f"  {row['rank']}. {row['method']} {row['path']} [{row['auth']}] score {row['scores']['combined']}")


if __name__ == "__main__":
    main()
