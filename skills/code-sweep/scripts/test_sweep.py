#!/usr/bin/env python3
"""Regression checks for the code-sweep skill. Reads the sample apps as text, runs nothing.

Usage:
  python3 skills/code-sweep/scripts/test_sweep.py
Exit 0 when every check passes.
"""
import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
EX = ROOT / "skills" / "code-sweep" / "examples"
MAPPER = ROOT / "skills" / "dataflow-mapper" / "examples"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "skills" / "hunter-kit" / "scripts"))
sys.path.insert(0, str(ROOT / "skills" / "hunt-orchestrator" / "scripts"))
import group_files  # noqa: E402
import plan_sweep  # noqa: E402
from validate_candidates import validate  # noqa: E402
from dedupe import group  # noqa: E402

FAILS = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def chunk_files(result):
    return [sorted(f["file"] for f in c["files"]) for c in result["chunks"]]


def main():
    # Grouping: portal-app's helpers that app.py imports land together, app.py alone.
    portal = group_files.build(MAPPER / "portal-app", None, budget=100)
    check("portal chunks", chunk_files(portal) == [["app.py"], ["auth.py", "store.py"], ["coupons.py"]],
          chunk_files(portal))
    # Every file lands in exactly one chunk and no chunk passes the budget (unless one file does).
    relay = group_files.build(MAPPER / "relay-app", None, budget=60)
    files = [f for c in chunk_files(relay) for f in c]
    check("relay each file once", len(files) == len(set(files)) == 7, files)
    check("relay budget", all(c["lines"] <= 60 or len(c["files"]) == 1 for c in relay["chunks"]))
    check("one language per chunk", all(len({Path(f["file"]).suffix for f in c["files"]}) == 1
                                        for c in relay["chunks"]))
    # Mapped lines: the seed map knows the routes, not the aliased sink, so jobs.py comes first.
    dmap = load(EX / "sweep-app-map.json")
    sweep = group_files.build(EX / "sweep-app", dmap)
    first = sweep["chunks"][0]["files"]
    check("unmapped file listed first", first[0]["file"] == "jobs.py" and not first[0]["mapped_lines"], first)
    check("saved chunks match", load(EX / "sweep-app-chunks.json")["chunks"] == sweep["chunks"])
    check("tests excluded on request",
          group_files.is_test("tests/test_app.py") and group_files.is_test("src/app.spec.js")
          and not group_files.is_test("src/contest.py"))

    # Plan: entries added under the budget, the rest skipped and noted, re-run replaces.
    plan = load(ROOT / "skills" / "hunt-orchestrator" / "examples" / "sample-app" / "sample-app-hunt-plan.json")
    chunks = {"chunks": [dict(c, id=f"chunk-0{n}") for n, c in enumerate(relay["chunks"][:3], 1)]}
    out = plan_sweep.add(copy.deepcopy(plan), chunks, "x-sweep-chunks.json", 2)
    names = [h["hunter"] for h in out["hunters"] if h["hunter"].startswith("sweep")]
    check("plan adds two", names == ["sweep-chunk-01", "sweep-chunk-02"], names)
    check("plan skips third", "sweep-chunk-03" in out["skipped"] and any("not read" in n for n in out["notes"]))
    brief = out["hunters"][-1]["brief"]
    check("brief has chunk", brief["chunk"] == "x-sweep-chunks.json#chunk-02"
          and brief["output"].endswith("sweep-chunk-02-candidates.json") and brief["map"])
    again = plan_sweep.add(copy.deepcopy(out), chunks, "x-sweep-chunks.json", 1)
    check("plan re-run replaces", sum(h["hunter"].startswith("sweep") for h in again["hunters"]) == 1)
    check("other hunters kept", len(again["hunters"]) == len(plan["hunters"]) + 1)

    # Validator: the example passes, and each sweep rule catches its break.
    cands = load(EX / "sweep-chunk-01-candidates.json")
    target = EX / "sweep-app"
    errors, _ = validate(cands, dmap, target)
    check("example valid", not errors, errors)
    for field, value, expect in (("confidence", "high", "cap confidence"),
                                 ("family", "", "'family'"),
                                 ("family", "web-output", "taxonomy lists"),
                                 ("id", "sweep-1", "swp-"),
                                 ("reasoning", "no closing line", "Sweep check")):
        bad = copy.deepcopy(cands)
        bad["findings"][0][field] = value
        errs, _ = validate(bad, dmap, target)
        check(f"rejects bad {field}={value!r}", any(expect in e for e in errs), errs)

    # Dedupe: a family hunter's finding on the same line and CWE is the primary.
    fam = dict(cands["findings"][0], id="inj-001", hunter="injection")
    groups = group([dict(cands["findings"][0]), fam])
    check("family hunter primary", len(groups) == 1 and groups[0]["primary"] == "inj-001", groups[:1])

    print(f"{len(FAILS)} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
