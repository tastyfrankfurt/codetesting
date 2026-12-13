#!/usr/bin/env python3
"""Regression checks for the hunter scripts against the saved sample-app run.

Usage: python3 skills/hunt-orchestrator/scripts/test_hunt.py
Uses only the committed example files and the mapper's sample app. Exit 0 when all pass.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills" / "hunter-kit" / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import families as fam  # noqa: E402
from select_flows import build  # noqa: E402
from validate_candidates import load, validate  # noqa: E402
from plan_hunters import plan  # noqa: E402
from dedupe import group, load_all  # noqa: E402
from check_triage import check  # noqa: E402

EX = ROOT / "skills" / "hunt-orchestrator" / "examples" / "sample-app"
MAP = ROOT / "skills" / "dataflow-mapper" / "examples" / "sample-app-dataflow.json"
APP = ROOT / "skills" / "dataflow-mapper" / "examples" / "sample-app"
FAILS = []


def expect(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        FAILS.append(msg)


def main():
    dmap = json.loads(MAP.read_text(encoding="utf-8"))
    table = fam.cwe_families()
    expect(table.get("CWE-319") == ["crypto-and-secrets", "external-calls"], "taxonomy table parses")
    for name in fam.family_names():
        expect(fam.hunter_context(name) is not None, f"hunter folder exists: {name}")
        expect(fam.knowledge_file(name) is not None, f"knowledge index exists: {name}")
        for row in fam.subfiles(name):
            expect(row["exists"], f"{name} index row resolves: {row['path']}")
    got = [h["hunter"] for h in plan(dmap, str(MAP), "targets/sample-app")["hunters"]]
    expect(got == ["injection", "path-and-files", "crypto-and-secrets", "access-control", "auth-and-secrets",
                   "dead-code", "malicious-code", "external-calls"], f"plan picks eight hunters: {got}")
    inj = build(dmap, "injection")
    expect([f["flow"]["id"] for f in inj["flows"]] == ["flow-1", "flow-2", "flow-3"], "injection flows")
    expect(sorted(inj["knowledge"]["load"]) == ["knowledge/cwe/injection/command-exec.md",
                                                "knowledge/cwe/injection/queries.md"], "injection loads two sub-files")
    cry = build(dmap, "crypto-and-secrets")
    expect("knowledge/cwe/external-calls/cleartext-and-tls.md" in cry["knowledge"]["load"],
           "crypto reaches the shared cleartext sub-file through its index")
    files = sorted((EX / "candidates").glob("*-candidates.json"))
    for path in files:
        errors, warnings = validate(load(path), dmap, str(APP))
        expect(not errors and not warnings, f"{path.name} validates ({len(errors)} errors, {len(warnings)} warnings)")
    _, cands, _, _ = load_all(files)
    seed = {"groups": group(cands)}
    ids = {c["id"] for c in cands}
    expect({"inj-001", "inj-002"} <= ids, "both planted injections found")
    findings = json.loads((EX / "sample-app-findings.json").read_text(encoding="utf-8"))["findings"]
    errors, _ = check(findings, seed, str(APP))
    expect(not errors, f"triage covers every candidate ({len(errors)} errors)")
    status = {f["id"]: f["status"] for f in findings}
    expect(status.get("inj-001") == "confirmed" and status.get("inj-002") == "confirmed", "injections confirmed")
    suppressed = {s.get("ref") for p in files for s in load(p).get("suppressed", [])}
    expect({"flow-3", "flow-4"} <= suppressed, "good twins flow-3 and flow-4 suppressed")
    print(f"{len(FAILS)} failed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
