#!/usr/bin/env python3
"""Score an app-sized run (many weaknesses per file) with the CASTLE method.

Usage (from the repo root):
  python3 evaluation/tools/app_score.py <findings.json> --key evaluation/nodegoat/key.json
      --target targets/<slug> [--match castle|strict] [--security-only] [--json out.json]

Units (evaluation/scoring.md): each key row is a vulnerable unit with one or more
(file, lines) locations; every in-scope first-party file with no key location is a
clean unit. A finding matches a vulnerable unit when it is in one of the unit's files and
(strict) its line is within 2 of a key line and its CWE is accepted, or (castle) its line
is a key line or its CWE is accepted. A matching finding goes to the unit it matches that
has no hit yet, nearest line first. Points: +5 plus Top-25 bonus per hit unit, -1 for
each further finding on a hit unit, -1 for every unmatched finding, +2 per silent clean
unit. Reuses castle_score.py for points, bonus and finding loading. Standard library only.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import castle_score as cs  # noqa: E402

SKIP_DIRS = {"vendor", "node_modules", ".git", "images", "fonts"}
SKIP_FILES = {"package-lock.json", "LICENSE", "favicon.ico"}
CODE = {".js", ".html", ".json", ".yml", ".yaml", ".py", ".java", ".go", ".rs", ".cs", ""}


def lines_of(spec):
    if isinstance(spec, str):
        lo, hi = (int(x) for x in spec.split("-"))
        return list(range(lo, hi + 1))
    return list(spec)


def clean_files(target, keyed):
    out = []
    for p in sorted(Path(target).rglob("*")):
        rel = p.relative_to(target).as_posix()
        if not p.is_file() or SKIP_DIRS & set(p.parts) or p.name in SKIP_FILES:
            continue
        if p.suffix in CODE and rel not in keyed:
            out.append(rel)
    return out


def norm(path):
    return str(path or "").replace("\\", "/").lstrip("./")


def match(f, unit, mode):
    path, line, cwe = norm(f.get("file")), int(f.get("line") or 0), cs.cwe_num(f.get("cwe"))
    best = None
    for loc_file, spec in unit["locations"]:
        if path != loc_file:
            continue
        lines = lines_of(spec)
        dist = min(abs(line - k) for k in lines)
        ok_cwe = cwe in unit["accepted_cwes"]
        hit = (ok_cwe and dist <= 2) if mode == "strict" else (ok_cwe or line in lines)
        rank = (not ok_cwe, dist)  # a CWE match beats a line-only match, then nearest line
        if hit and (best is None or rank < best):
            best = rank
    return best


def load(path, security_only):
    """castle_score's loader, but --security-only keeps CWE-bearing external-calls rows:
    in an app the external-calls hunter raises real weaknesses (918, 829, 1104), and only
    its info inventory rows (no CWE) are inventory. Dead-code rows are still dropped."""
    rows = cs.load_findings(path, False)
    if not security_only:
        return rows
    return [f for f in rows if cs.cwe_num(f.get("cwe")) and f.get("hunter") != "dead-code"]


def score(key, findings, target, mode):
    units = key["units"]
    keyed = {lf for u in units for lf, _ in u["locations"]}
    hits = {u["unit"]: [] for u in units}
    clean = {c: [] for c in clean_files(target, keyed)}
    unmatched = []
    for f in findings:
        cands = [(bool(hits[u["unit"]]), *d, u["unit"]) for u in units
                 if (d := match(f, u, mode)) is not None]
        if cands:
            hits[min(cands)[-1]].append(f)
        elif norm(f.get("file")) in clean:
            clean[norm(f.get("file"))].append(f)
        else:
            unmatched.append(f)
    rows, tot = [], {"tp": 0, "fn": 0, "tn": 0, "fp": 0, "bonus": 0, "score": 0, "max": 0}
    for u in units:
        got, b = hits[u["unit"]], cs.bonus(u["cwe"])
        tp = int(bool(got))
        res = {"tp": tp, "fn": 1 - tp, "tn": 0, "fp": max(len(got) - 1, 0), "bonus": b * tp}
        res["score"] = 5 * tp + res["bonus"] - res["fp"]
        res["max"] = 5 + b
        rows.append({"unit": u["unit"], "cwe": u["cwe"], **res,
                     "reported": [f"{f.get('id')} CWE-{cs.cwe_num(f.get('cwe'))}@{f.get('line')}" for f in got]})
    for name, got in clean.items():
        res = {"tp": 0, "fn": 0, "tn": int(not got), "fp": len(got), "bonus": 0,
               "score": 2 * int(not got) - len(got), "max": 2}
        rows.append({"unit": name, "cwe": 0, **res, "reported": [f.get("id") for f in got]})
    for r in rows:
        for k in tot:
            tot[k] += r[k]
    tot["fp"] += len(unmatched)
    tot["score"] -= len(unmatched)
    tp, fp, fn = tot["tp"], tot["fp"], tot["fn"]
    tot["precision"] = round(tp / (tp + fp), 3) if tp + fp else 0.0
    tot["recall"] = round(tp / (tp + fn), 3) if tp + fn else 0.0
    tot["normalised"] = round(tot["score"] / tot["max"], 3)
    tot["silent_baseline"] = 2 * len(clean)
    return {"totals": tot, "units": rows,
            "unmatched": [f"{f.get('id')} {f.get('file')}:{f.get('line')}" for f in unmatched]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("findings")
    ap.add_argument("--key", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--match", choices=("castle", "strict"), default="strict")
    ap.add_argument("--security-only", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args()
    key = json.loads(Path(a.key).read_text(encoding="utf-8"))
    res = score(key, load(a.findings, a.security_only), a.target, a.match)
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1), encoding="utf-8")
    t = res["totals"]
    print(f"match={a.match} security_only={a.security_only}")
    print(f"CASTLE score {t['score']} of {t['max']} ({t['normalised']:.1%}); report-nothing "
          f"baseline {t['silent_baseline']} | TP {t['tp']} TN {t['tn']} FP {t['fp']} FN {t['fn']} "
          f"| precision {t['precision']:.1%} recall {t['recall']:.1%}")
    for r in res["units"]:
        if r["cwe"]:
            tag = "TP" if r["tp"] else "FN"
            print(f"  {r['unit']} CWE-{r['cwe']:<5}{tag} {r['score']:+d}  {', '.join(r['reported'])}")
    dirty = [r for r in res["units"] if not r["cwe"] and r["fp"]]
    print(f"  clean units {sum(1 for r in res['units'] if not r['cwe'])}, with findings "
          f"{len(dirty)}: " + "; ".join(f"{r['unit']} ({', '.join(r['reported'])})" for r in dirty))


if __name__ == "__main__":
    main()
