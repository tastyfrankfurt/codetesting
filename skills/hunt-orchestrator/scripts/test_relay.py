#!/usr/bin/env python3
"""Golden checks for the third sample, relay-app: concurrency and auth-and-secrets twins in
seven languages. test_hunt.py runs these too.

Usage: python3 skills/hunt-orchestrator/scripts/test_relay.py
Seeds the sample (text only, never runs it), then checks the saved map and candidates.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills" / "hunter-kit" / "scripts"))
sys.path.insert(0, str(ROOT / "skills" / "dataflow-mapper" / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan_lib as sl  # noqa: E402
from seed_map import Seeder  # noqa: E402
from select_flows import build  # noqa: E402
from validate_candidates import load, validate  # noqa: E402
from plan_hunters import plan  # noqa: E402

EX = ROOT / "skills" / "dataflow-mapper" / "examples"
APP = EX / "relay-app"
MAP = EX / "relay-app-dataflow.json"
CANDS = ROOT / "skills" / "hunt-orchestrator" / "examples" / "relay-app" / "candidates"
# Every planted line, bad and good twin, that the seed must mark: (file, line, kind).
SEEDED = [("worker.c", 47, "lock-or-thread"), ("worker.c", 48, "lock-or-thread"),
          ("worker.c", 49, "lock-or-thread"), ("worker.c", 37, "lock-or-thread"),
          ("Registry.java", 17, "lock-or-thread"), ("Registry.java", 40, "lock-or-thread"),
          ("Registry.java", 45, "lock-or-thread"), ("TokenGate.cs", 21, "credential-use"),
          ("TokenGate.cs", 42, "credential-use"), ("quota.go", 32, "lock-or-thread"),
          ("quota.go", 44, "credential-use"), ("quota.go", 54, "credential-use"),
          ("session.js", 9, "credential-use"), ("session.js", 14, "credential-use"),
          ("session.js", 29, "credential-use"), ("session.js", 34, "credential-use"),
          ("ledger.rs", 7, "lock-or-thread"), ("ledger.rs", 19, "lock-or-thread"),
          ("ledger.rs", 29, "lock-or-thread"), ("ledger.rs", 37, "credential-use"),
          ("ledger.rs", 44, "credential-use"), ("gateway.py", 35, "credential-use"),
          ("gateway.py", 47, "credential-use")]
PLANTED = {"concurrency": {"CWE-364", "CWE-479", "CWE-366", "CWE-609", "CWE-572", "CWE-362"},
           "auth-and-secrets": {"CWE-347", "CWE-290", "CWE-307", "CWE-384", "CWE-1391"}}
TWINS = {"concurrency": {"snk-26", "snk-24", "snk-28", "ep-2", "snk-3", "snk-9", "snk-11", "snk-15"},
         "auth-and-secrets": {"flow-2", "flow-4", "flow-6", "flow-8", "snk-13", "snk-20", "src-4"}}
LANGS = ["c-cpp", "csharp", "go", "java", "javascript", "python", "rust"]


def seed():
    sigs, hints = sl.load_signatures(), sl.load_cwe_hints()
    files, _ = sl.walk(APP, sigs)
    seeder = Seeder("relay-app")
    for rel, lang, lines in files:
        seeder.scan_file(rel, lang, lines, sigs[lang], hints)
    return sorted({lang for _, lang, _ in files}), {(s["file"], s["line"], s["kind"]) for s in seeder.map["sinks"]}


def run(expect):
    langs, sinks = seed()
    expect(langs == LANGS, f"relay seed covers seven languages: {langs}")
    missed = [s for s in SEEDED if s not in sinks]
    expect(not missed, f"relay seed marks every planted line: {missed} missed")
    dmap = json.loads(MAP.read_text(encoding="utf-8"))
    got = [h["hunter"] for h in plan(dmap, str(MAP), "targets/relay-app")["hunters"]]
    expect({"concurrency", "auth-and-secrets"} <= set(got), f"relay plan picks both families: {got}")
    loads = {f: set(build(dmap, f)["knowledge"]["load"]) for f in PLANTED}
    conc = {f"knowledge/cwe/concurrency/{n}.md" for n in ("shared-state", "signals", "thread-api")}
    expect(conc <= loads["concurrency"], "relay concurrency loads all three of its sub-files")
    auth = {f"knowledge/cwe/auth-and-secrets/{n}.md" for n in ("tokens", "login", "sessions")}
    expect(auth <= loads["auth-and-secrets"], "relay auth loads tokens, login and sessions")
    for family in PLANTED:
        data = load(CANDS / f"{family}-candidates.json")
        errors, warnings = validate(data, dmap, str(APP))
        expect(not errors and not warnings, f"relay {family} validates ({len(errors)} errors, {len(warnings)} warnings)")
        cwes = {f["cwe"] for f in data["findings"]}
        expect(PLANTED[family] <= cwes, f"relay {family} finds every plant: {sorted(PLANTED[family] - cwes)} missing")
        refs = {s["ref"] for s in data["suppressed"]}
        expect(TWINS[family] <= refs, f"relay {family} suppresses every twin: {sorted(TWINS[family] - refs)} missing")
        hit = {c for f in data["findings"] for c in f.get("covers", [])}
        expect(not hit & TWINS[family], f"relay {family} reports no twin: {sorted(hit & TWINS[family])}")


def main():
    fails = []

    def expect(cond, msg):
        print(("PASS " if cond else "FAIL ") + msg)
        if not cond:
            fails.append(msg)
    run(expect)
    print(f"{len(fails)} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
