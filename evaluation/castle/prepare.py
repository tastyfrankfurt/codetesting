"""Build a blind copy of a CASTLE-C250 subset and its answer key.

Usage (from the repo root):
  python3 evaluation/castle/prepare.py [--per-cwe-vuln 1] [--per-cwe-clean 1] [--seed 7]
      [--slug cutils] [--key /root/castle-private/castle-key.json] [--exclude old-key.json]

Downloads the parsed dataset at a pinned commit, picks tests per CWE with a fixed seed,
blanks every comment (line numbers stay as upstream, so key lines fit both copies),
neutralises the few string literals that name the weakness, and writes each test as
targets/<slug>/unit-NN.c in shuffled order. The key goes OUTSIDE the repository, so no
agent reading this workspace can see it. Standard library only. Never runs target code.
"""
import argparse
import json
import random
import re
import sys
import urllib.request
from pathlib import Path

COMMIT = "0f1105172d7b7d1daec336f1803f3a2aec7bac5b"  # CASTLE-Benchmark, dataset v1.3
URL = (f"https://raw.githubusercontent.com/CASTLE-Benchmark/CASTLE-Benchmark/{COMMIT}"
       "/datasets/CASTLE-C250.json")
ROOT = Path(__file__).resolve().parents[2]
# String literals that label the answer. Keep the program's behaviour, drop the label.
LABELS = [(" (INSECURE)", ""), ("Directory traversal attempt detected!", "Rejected path")]


def blank_comments(code):
    """Replace // and /* */ comments with spaces, keeping every newline."""
    out, i, n = [], 0, len(code)
    while i < n:
        c = code[i]
        if c in "\"'":
            j = i + 1
            while j < n and code[j] != c:
                j += 2 if code[j] == "\\" else 1
            out.append(code[i:j + 1])
            i = j + 1
        elif code.startswith("//", i):
            j = code.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif code.startswith("/*", i):
            j = code.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", code[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "\n".join(line.rstrip() for line in "".join(out).split("\n"))


def load(source):
    if source:
        return json.loads(Path(source).read_text(encoding="utf-8"))
    with urllib.request.urlopen(URL, timeout=60) as resp:  # noqa: S310 (pinned https URL)
        return json.loads(resp.read().decode("utf-8"))


def accepted(dataset, cwe):
    """The CWE plus its direct parents and children, as CASTLE's scorer accepts them."""
    entry = dataset.get("cwes", {}).get(str(cwe), {})
    ids = [cwe]
    for rel in entry.get("parents", []) + entry.get("children", []):
        ids += [int(k) for k in rel]
    return sorted(set(ids))


def pick(tests, per_vuln, per_clean, rng):
    by_cwe = {}
    for t in tests:
        by_cwe.setdefault(t["cwe"], {True: [], False: []})[t["vulnerable"]].append(t)
    chosen = []
    for cwe in sorted(by_cwe):
        for flag, count in ((True, per_vuln), (False, per_clean)):
            pool = sorted(by_cwe[cwe][flag], key=lambda t: t["number"])
            chosen += rng.sample(pool, min(count, len(pool)))
    rng.shuffle(chosen)
    return chosen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-cwe-vuln", type=int, default=1)
    ap.add_argument("--per-cwe-clean", type=int, default=1)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--slug", default="cutils")
    ap.add_argument("--key", default="/root/castle-private/castle-key.json")
    ap.add_argument("--dataset", help="local copy of CASTLE-C250.json instead of downloading")
    ap.add_argument("--exclude", help="an earlier key: skip its tests, for a disjoint re-run")
    args = ap.parse_args()
    key_path = Path(args.key).resolve()
    if ROOT in key_path.parents:
        sys.exit("refusing to write the answer key inside the repository")
    data = load(args.dataset)
    if args.exclude:
        used = {u["castle_id"] for u in json.loads(Path(args.exclude).read_text())["units"]}
        data["tests"] = [t for t in data["tests"] if t["id"] not in used]
    chosen = pick(data["tests"], args.per_cwe_vuln, args.per_cwe_clean, random.Random(args.seed))
    target = ROOT / "targets" / args.slug
    target.mkdir(parents=True, exist_ok=True)
    for old in target.glob("unit-*.c"):
        old.unlink()
    units = []
    for i, t in enumerate(chosen, 1):
        name = f"unit-{i:02d}.c"
        code = blank_comments(t["code"])
        for old, new in LABELS:
            code = code.replace(old, new)
        (target / name).write_text(code.rstrip("\n") + "\n", encoding="utf-8")
        units.append({"unit": name, "castle_id": t["id"], "vulnerable": t["vulnerable"],
                      "cwe": t["cwe"], "accepted_cwes": accepted(data, t["cwe"]),
                      "lines": t["lines"], "description": t["description"]})
    key = {"dataset": "CASTLE-C250", "version": data.get("version"), "commit": COMMIT,
           "seed": args.seed, "target": f"targets/{args.slug}", "units": units}
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(json.dumps(key, indent=1), encoding="utf-8")
    vuln = sum(u["vulnerable"] for u in units)
    print(f"{len(units)} units ({vuln} vulnerable) in targets/{args.slug}; key at {key_path}")


if __name__ == "__main__":
    main()
