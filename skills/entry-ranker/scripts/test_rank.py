#!/usr/bin/env python3
"""Regression checks for the entry-ranker skill on examples/shop-app. Reads text, runs nothing.

Usage:
  python3 skills/entry-ranker/scripts/test_rank.py
Exit 0 when every check passes.
"""
import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
APP = HERE.parent / "examples" / "shop-app"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "skills" / "dataflow-mapper" / "scripts"))
import rank_entries  # noqa: E402
import route_lib  # noqa: E402
import usage_lib  # noqa: E402

FAILS = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


def seed_map(tmp):
    import subprocess
    out = Path(tmp) / "shop-seed.json"
    subprocess.run([sys.executable, str(ROOT / "skills/dataflow-mapper/scripts/seed_map.py"),
                    str(APP), "shop", "-o", str(out)], check=True, capture_output=True)
    return out


def main():
    with tempfile.TemporaryDirectory() as tmp:
        result = rank_entries.rank(seed_map(tmp), APP)
        log = Path(tmp) / "access.log"
        log.write_text("\n".join(['1.2.3.4 - - [x] "GET /orders/7 HTTP/1.1" 200 1'] * 50) + "\n")
        by_usage = rank_entries.rank(seed_map(tmp), APP, by="usage", access_log=log)
    rows = {f"{r['method']} {r['path']}": r for r in result["entries"]}
    check("six live routes, commented-out route skipped", len(rows) == 6, sorted(rows))
    check("public eval route ranks first", result["entries"][0]["path"] == "/quote")
    quote = rows.get("POST /quote", {})
    check("quote reaches code-eval", "code-eval" in quote.get("sink_kinds", []))
    check("quote params from req.body", [p["name"] for p in quote.get("params", [])] == ["qty", "price"])
    check("quote frontend refs counted", quote.get("usage", {}).get("frontend_refs") == 2)
    order = rows.get("GET /orders/:orderId", {})
    check("middleware marks user auth", order.get("auth") == "user")
    check("one-hop callee finds nosql sink", "nosql-query" in order.get("sink_kinds", []))
    check("path param found", {"name": "orderId", "in": "path"} in order.get("params", []))
    admin = rows.get("POST /admin/backup", {})
    check("router mount prefixes path", bool(admin), sorted(rows))
    check("admin middleware lowers exposure", admin.get("auth") == "admin")
    check("mount recorded", result["mounts"] and result["mounts"][0]["path"] == "/admin")
    check("inline redirect handler", "redirect" in rows.get("GET /go", {}).get("sink_kinds", []))
    check("access log puts /orders/:orderId first by usage",
          by_usage["entries"][0]["path"] == "/orders/:orderId" and
          by_usage["entries"][0]["usage"]["log_hits"] == 50)
    flask = route_lib.parse_route(['@app.route("/a/<int:x>", methods=["GET", "POST"])',
                                   "@login_required", "def a(x):"], 3)
    check("flask decorator parsed", flask["method"] == "GET,POST" and flask["path"] == "/a/<int:x>")
    check("flask auth decorator", route_lib.auth_level(flask, "", "")[0] == "user")
    spring = route_lib.parse_route(['@PostMapping("/pay")', "public R pay(@RequestParam String amt) {"], 2)
    check("spring mapping parsed", spring["method"] == "POST" and spring["path"] == "/pay")
    check("route regex matches concrete path", bool(usage_lib.route_regex("/a/:id/b").match("/a/9/b?x=1")))
    md = rank_entries.to_markdown(result, 3)
    check("markdown table has three rows", md.count("\n| ") == 4)
    json.dumps(result)
    print(f"\n{len(FAILS)} failed" if FAILS else "\nall checks passed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
