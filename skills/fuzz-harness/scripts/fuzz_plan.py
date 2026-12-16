#!/usr/bin/env python3
"""Turn the top-ranked entry points into fuzz specs: hypotheses first, payloads second.

Each spec names the route, its inputs, the payload sets chosen from the sink kinds the
handler reaches, and the hypotheses (map sinks and hunt/triage candidates) the run should
confirm or refute. The model completes the spec (session, encoding, base values) before
any run. Static: reads JSON only, contacts nothing.

Usage:
  python3 fuzz_plan.py <ranking.json> --map <map.json> [--top 5]
      [--candidates FILE ...] -o <slug>-fuzz-plan.json
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "entry-ranker" / "scripts"))
from span_lib import sub_kind  # noqa: E402
ENGINES = {".py": "atheris", ".js": "jazzer.js", ".mjs": "jazzer.js", ".cjs": "jazzer.js",
           ".ts": "jazzer.js", ".java": "jazzer", ".kt": "jazzer", ".go": "go-native",
           ".rs": "cargo-fuzz", ".c": "libfuzzer", ".cc": "libfuzzer", ".cpp": "libfuzzer",
           ".cs": "sharpfuzz"}
CODE_LEVEL = {"regex-test", "deserialise", "memory-copy", "format-string", "arithmetic",
              "allocation", "file-path"}
BASE_VALUES = [(r"(?i)e-?mail", "fz@example.test"), (r"(?i)url|uri|link|href|redirect", "/"),
               (r"(?i)id$|num|count|amount|tax|qty|threshold|age|port|page|limit|size", "1"),
               (r"(?i)date", "2020-01-01"), (r"(?i)pass", "Fz-Passw0rd!")]


def base_value(name):
    return next((v for rx, v in BASE_VALUES if re.search(rx, name)), "fz")


def load_candidates(paths):
    out = []
    for path in paths or []:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        items = data.get("findings", data.get("candidates", [])) if isinstance(data, dict) else data
        out += [c for c in items if isinstance(c, dict) and c.get("status") != "rejected"]
    return out


def near(node, cand, slack=2):
    return node.get("file") == cand.get("file") and abs(node.get("line", 0) - cand.get("line", 0)) <= slack


def hypotheses(row, nodes, candidates):
    """Map sinks the handler reaches, plus candidates at those sinks or in the handler body."""
    out, handler = [], row["handler"]
    for sid in row["sink_ids"]:
        node = nodes.get(sid)
        if not node:
            continue
        hits = [c["id"] for c in candidates if near(node, c)]
        out.append({"sink": sid, "kind": sub_kind(node), "file": node["file"], "line": node["line"],
                    "cwe_hints": node.get("cwe_hints", []), "candidates": hits})
    for cand in candidates:
        inside = cand.get("file") == handler.get("file") and \
            handler.get("line", 0) <= cand.get("line", 0) <= handler.get("end", 0)
        if inside and not any(cand["id"] in h["candidates"] for h in out):
            out.append({"sink": "", "kind": "", "file": cand["file"], "line": cand["line"],
                        "cwe_hints": [cand.get("cwe", "")], "candidates": [cand["id"]]})
    return out


def spec_for(row, nodes, candidates):
    path_params = {p["name"]: base_value(p["name"]) for p in row["params"] if p["in"] == "path"}
    params = [{"name": p["name"], "in": p["in"], "base": base_value(p["name"])}
              for p in row["params"] if p["in"] != "path"]
    if sum(p["base"] == "1" for p in params) * 2 >= len(params):  # numeric form: unknowns stay numeric
        params = [dict(p, base="1" if p["base"] == "fz" else p["base"]) for p in params]
    params += [{"name": n, "in": "path", "base": v} for n, v in path_params.items()]
    sets = [k for k in row["sink_kinds"]] + ["generic"]
    ext = Path(row["handler"].get("file", "")).suffix
    deep = [k for k in row["sink_kinds"] if k in CODE_LEVEL]
    return {
        "entry_id": row["entry_id"], "rank": row["rank"], "method": row["method"].split(",")[0],
        "path": row["path"], "auth": row["auth"], "encoding": "query" if row["method"] == "GET" else "form",
        "params": params, "payload_sets": sets,
        "hypotheses": hypotheses(row, nodes, candidates),
        "handler": row["handler"], "harness": "http",
        "code_level": {"engine": ENGINES.get(ext, ""), "why": deep} if deep else None,
        "todo": [t for t in [
            "check params against the handler body; add any the ranker missed" if not params else "",
            "fill session.login (auth is " + row["auth"] + ")" if row["auth"] != "public" else "",
            "set encoding to json if the app parses JSON bodies",
            "replace {param} segments in path with a valid value" if path_params else ""] if t]}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("ranking")
    ap.add_argument("--map", required=True)
    ap.add_argument("--top", type=int, default=5)
    ap.add_argument("--candidates", nargs="*")
    ap.add_argument("-o", "--out", required=True)
    args = ap.parse_args()
    ranking = json.loads(Path(args.ranking).read_text(encoding="utf-8"))
    dmap = json.loads(Path(args.map).read_text(encoding="utf-8"))
    nodes = {n["id"]: n for n in dmap.get("sinks", []) + dmap.get("external_calls", [])}
    candidates = load_candidates(args.candidates)
    rows = [r for r in ranking["entries"] if r["handler"].get("file")][:args.top]
    plan = {"target": ranking.get("target", ""), "ranking": args.ranking,
            "base_url": "http://127.0.0.1:PORT", "allow_hosts": [],
            "session": {"login": None},
            "limits": {"max_requests": 2000, "delay_s": 0.05, "timeout_s": 10, "timing_delay_s": 3},
            "specs": [spec_for(r, nodes, candidates) for r in rows]}
    Path(args.out).write_text(json.dumps(plan, indent=1) + "\n", encoding="utf-8")
    print(f"{len(plan['specs'])} fuzz specs -> {args.out}")
    for spec in plan["specs"]:
        print(f"  {spec['method']} {spec['path']}: {', '.join(spec['payload_sets'])}; "
              f"{len(spec['hypotheses'])} hypotheses; todo {len(spec['todo'])}")


if __name__ == "__main__":
    main()
