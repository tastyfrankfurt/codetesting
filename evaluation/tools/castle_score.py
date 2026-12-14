"""Score findings against a per-unit answer key with the CASTLE method.

Usage (from the repo root):
  python3 evaluation/tools/castle_score.py <findings.json> --key /tmp/castle-key.json
      [--match castle|strict] [--security-only] [--json out.json]

Key: {"units": [{"unit": "unit-01.c", "vulnerable": true, "cwe": 416,
                 "accepted_cwes": [416, 672, 825], "lines": [20]}, ...]}
Findings: a list or {"findings": [...]} in shared/finding-format.md. Rejected findings
are dropped. A finding belongs to the unit whose file name matches its `file`.

Per unit (evaluation/scoring.md):
  vulnerable and matched   +5 + Top-25 bonus, and -1 for every other finding on the unit
  clean and silent         +2
  anything else            -1 for every finding (FN itself costs 0)
Match modes: `castle` = line in key lines OR CWE accepted (upstream rule); `strict` =
line within 2 of a key line AND CWE accepted. `--related` widens the accepted CWEs
with the RELATED table. Standard library only.
"""
import argparse
import signal
import json
import re
from pathlib import Path

POINTS = {"tp": 5, "tn": 2, "fp": -1, "fn": 0}
# MITRE CWE Top 25 (2023), the list CASTLE's bonus uses. Rank r earns 5 - (r - 1) // 5.
TOP25 = [79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269, 502, 200,
         863, 918, 119, 476, 798, 190, 400, 306]
INVENTORY = {"dead-code", "external-calls"}  # hunters whose rows are not vuln claims
# Well-known MITRE links CASTLE's parent/child lists leave out (chains and compounds).
# Used only with --related, and always reported next to the plain result.
RELATED = {476: [690], 787: [120, 680], 125: [126, 127], 770: [789, 400], 843: [704],
           362: [366, 567], 22: [23, 36], 327: [328, 329], 522: [256, 523, 312]}


def cwe_num(value):
    m = re.search(r"(\d+)", str(value or ""))
    return int(m.group(1)) if m else 0


def bonus(cwe):
    return 5 - TOP25.index(cwe) // 5 if cwe in TOP25 else 0


def load_findings(path, security_only):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    rows = data.get("findings", data) if isinstance(data, dict) else data
    out = []
    for f in rows:
        if f.get("status") == "rejected":
            continue
        if security_only and (f.get("hunter") in INVENTORY or not cwe_num(f.get("cwe"))):
            continue
        out.append(f)
    return out


def is_match(f, unit, mode, related=False):
    ok = set(unit["accepted_cwes"]) | (set(RELATED.get(unit["cwe"], [])) if related else set())
    cwe_ok = cwe_num(f.get("cwe")) in ok
    line = int(f.get("line") or 0)
    if mode == "castle":
        return cwe_ok or (line > 0 and line in unit["lines"])
    return cwe_ok and any(abs(line - k) <= 2 for k in unit["lines"])


def score_unit(unit, found, mode, related=False):
    hits = [f for f in found if unit["vulnerable"] and is_match(f, unit, mode, related)]
    if hits:
        res = {"tp": 1, "tn": 0, "fn": 0, "fp": len(found) - 1, "bonus": bonus(unit["cwe"])}
    elif unit["vulnerable"]:
        res = {"tp": 0, "tn": 0, "fn": 1, "fp": len(found), "bonus": 0}
    else:
        res = {"tp": 0, "tn": int(not found), "fn": 0, "fp": len(found), "bonus": 0}
    res["score"] = sum(POINTS[k] * res[k] for k in POINTS) + res["bonus"]
    res["max"] = 5 + bonus(unit["cwe"]) if unit["vulnerable"] else 2
    return res


def score(key, findings, mode, related=False):
    units = {u["unit"]: u for u in key["units"]}
    by_unit = {name: [] for name in units}
    stray = []
    for f in findings:
        name = Path(str(f.get("file", ""))).name
        (by_unit[name] if name in by_unit else stray).append(f)
    rows = []
    for name, unit in units.items():
        res = score_unit(unit, by_unit[name], mode, related)
        rows.append({"unit": name, "castle_id": unit.get("castle_id"), "cwe": unit["cwe"],
                     "vulnerable": unit["vulnerable"], **res,
                     "reported": [f"{f.get('cwe')}@{f.get('line')}" for f in by_unit[name]]})
    tot = {k: sum(r[k] for r in rows) for k in ("tp", "tn", "fp", "fn", "bonus", "score", "max")}
    tot["fp"] += len(stray)
    tot["score"] -= len(stray)
    tp, fp, fn = tot["tp"], tot["fp"], tot["fn"]
    tot["precision"] = round(tp / (tp + fp), 3) if tp + fp else 0.0
    tot["recall"] = round(tp / (tp + fn), 3) if tp + fn else 0.0
    p, r = tot["precision"], tot["recall"]
    tot["f1"] = round(2 * p * r / (p + r), 3) if p + r else 0.0
    tot["normalised"] = round(tot["score"] / tot["max"], 3) if tot["max"] else 0.0
    tot["silent_baseline"] = sum(2 for r in rows if not r["vulnerable"])
    return {"mode": mode, "related": related, "totals": tot, "units": rows, "stray": len(stray)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings")
    ap.add_argument("--key", required=True)
    ap.add_argument("--match", choices=("castle", "strict"), default="castle")
    ap.add_argument("--security-only", action="store_true",
                    help="drop dead-code and external-calls rows and rows without a CWE")
    ap.add_argument("--related", action="store_true", help="also accept the RELATED links")
    ap.add_argument("--json", help="write the full result here")
    args = ap.parse_args()
    key = json.loads(Path(args.key).read_text(encoding="utf-8"))
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    result = score(key, load_findings(args.findings, args.security_only), args.match, args.related)
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=1), encoding="utf-8")
    t = result["totals"]
    print(f"mode={args.match} security_only={args.security_only} related={args.related}")
    print(f"CASTLE score {t['score']} of {t['max']} ({t['normalised']:.1%}); "
          f"report-nothing baseline {t['silent_baseline']}")
    print(f"TP {t['tp']} TN {t['tn']} FP {t['fp']} FN {t['fn']} bonus {t['bonus']} | "
          f"precision {t['precision']:.1%} recall {t['recall']:.1%} F1 {t['f1']:.1%}")
    for r in result["units"]:
        tag = "TP" if r["tp"] else "TN" if r["tn"] else "FN" if r["fn"] else "FP"
        print(f"  {r['unit']} CWE-{r['cwe']:<4} {'V' if r['vulnerable'] else '-'} {tag} "
              f"{r['score']:+d}  {', '.join(r['reported'])}")


if __name__ == "__main__":
    main()
