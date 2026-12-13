#!/usr/bin/env python3
"""Regression checks for the hunter scripts against the saved sample-app, portal-app and
relay-app runs.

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
import test_relay  # noqa: E402

EX = ROOT / "skills" / "hunt-orchestrator" / "examples" / "sample-app"
MAP = ROOT / "skills" / "dataflow-mapper" / "examples" / "sample-app-dataflow.json"
APP = ROOT / "skills" / "dataflow-mapper" / "examples" / "sample-app"
PORTAL = ROOT / "skills" / "hunt-orchestrator" / "examples" / "portal-app"
PMAP = ROOT / "skills" / "dataflow-mapper" / "examples" / "portal-app-dataflow.json"
PAPP = ROOT / "skills" / "dataflow-mapper" / "examples" / "portal-app"
PLANTED = {"CWE-79", "CWE-601", "CWE-532", "CWE-209", "CWE-502", "CWE-566", "CWE-306",
           "CWE-789", "CWE-362", "CWE-755", "CWE-1391"}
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
    portal()
    test_relay.run(expect)
    print(f"{len(FAILS)} failed")
    return 1 if FAILS else 0


def portal():
    """Second target: the second-pass and added families, run as fresh subagents."""
    pmap = json.loads(PMAP.read_text(encoding="utf-8"))
    got = {h["hunter"] for h in plan(pmap, str(PMAP), "targets/portal-app")["hunters"]}
    new = {"web-output", "info-exposure", "resource-and-errors", "concurrency", "access-control",
           "auth-and-secrets", "deserialization"}
    expect(new <= got, f"portal plan picks the seven new hunters: {sorted(new - got)} missing")
    files = sorted((PORTAL / "candidates").glob("*-candidates.json"))
    for path in files:
        errors, warnings = validate(load(path), pmap, str(PAPP))
        expect(not errors and not warnings, f"portal {path.name} validates ({len(errors)} errors, {len(warnings)} warnings)")
    for path in sorted((EX / "added").glob("*-candidates.json")):
        errors, warnings = validate(load(path), json.loads(MAP.read_text(encoding="utf-8")), str(APP))
        expect(not errors and not warnings, f"sample-app added {path.name} validates")
    cwes = {f["cwe"] for p in files for f in load(p)["findings"]}
    expect(PLANTED <= cwes, f"every planted portal case found: {sorted(PLANTED - cwes)} missing")
    suppressed = {s.get("ref") for p in files for s in load(p).get("suppressed", [])}
    twins = {"flow-2", "flow-4", "flow-9", "flow-11"}
    expect(twins <= suppressed, f"portal good twins suppressed: {sorted(twins - suppressed)} missing")


if __name__ == "__main__":
    sys.exit(main())
