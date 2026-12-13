#!/usr/bin/env python3
"""Check Stage 04 verified findings against the triage seed before the report is built.

Usage:
  python3 skills/hunt-orchestrator/scripts/check_triage.py <findings.json> --seed <triage-seed.json>
      [--target targets/<project>]

Checks the Stage 04 Audit table and the verified shape in shared/finding-format.md:
every candidate id appears in exactly one finding's `merged_from` (rejected ones included);
`status` is confirmed, likely, rejected or needs-human; confirmed and likely findings have a
`fix` (unless `info`); rejected findings have `verifier_notes` giving the reason; each finding keeps the
candidate fields and passes the hunter-kit candidate checks (locations, scales, cwe form).
Exit 0 when clean.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills" / "hunter-kit" / "scripts"))
from validate_candidates import REQUIRED, SEVERITIES, CONFIDENCES, check_location  # noqa: E402

STATUSES = {"confirmed", "likely", "rejected", "needs-human"}


def check(findings, seed, target):
    errors, warnings, cache = [], [], {}
    expected = {i for g in seed.get("groups", []) for i in g["merged_from"]}
    seen = {}
    for pos, item in enumerate(findings):
        where = f"findings[{pos}] {item.get('id', '?')}"
        for key in REQUIRED:
            if key not in item or item[key] in (None, ""):
                errors.append(f"{where}: missing '{key}'")
        if item.get("status") not in STATUSES:
            errors.append(f"{where}: status {item.get('status')!r} not in {sorted(STATUSES)}")
        if item.get("severity") not in SEVERITIES or item.get("confidence") not in CONFIDENCES:
            errors.append(f"{where}: severity or confidence not in scale")
        merged = item.get("merged_from") or []
        if not merged:
            errors.append(f"{where}: missing 'merged_from'")
        for cid in merged:
            if cid in seen:
                errors.append(f"{where}: candidate {cid} already merged into {seen[cid]}")
            seen[cid] = item.get("id")
            if cid not in expected:
                warnings.append(f"{where}: {cid} is not a candidate id in the seed")
        if item.get("status") in ("confirmed", "likely") and not item.get("fix") and item.get("severity") != "info":
            errors.append(f"{where}: confirmed and likely findings need a 'fix'")
        if item.get("status") == "rejected" and not item.get("verifier_notes"):
            errors.append(f"{where}: rejected findings need 'verifier_notes' with the reason")
        if item.get("status") == "confirmed" and not item.get("verifier_notes"):
            warnings.append(f"{where}: say what was re-read in 'verifier_notes'")
        check_location(where, item.get("file"), item.get("line"), target, cache, errors)
    for cid in sorted(expected - set(seen)):
        errors.append(f"candidate {cid} is not in any finding's merged_from")
    return errors, warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("findings")
    parser.add_argument("--seed", required=True)
    parser.add_argument("--target")
    args = parser.parse_args()
    data = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    findings = data if isinstance(data, list) else data.get("findings", [])
    seed = json.loads(Path(args.seed).read_text(encoding="utf-8"))
    errors, warnings = check(findings, seed, args.target)
    for msg in warnings:
        print(f"WARN  {msg}")
    for msg in errors:
        print(f"ERROR {msg}")
    if not errors:
        counts = {s: sum(1 for f in findings if f.get("status") == s) for s in sorted(STATUSES)}
        print("OK    " + ", ".join(f"{v} {k}" for k, v in counts.items()))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
