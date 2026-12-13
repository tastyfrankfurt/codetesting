#!/usr/bin/env python3
"""Page report output so every file stays within the workspace's 150-line rule.

Stage outputs are not committed, so this is only needed when a report is kept in the
repository (an evaluation, a golden example) or handed to a reader with a line limit.

Usage:
  python3 page_output.py md <report.md> <out_dir> [--prefix report] [--max 150]
      Splits at headings (#, ## or ###) into <prefix>-01.md, -02.md ... Every part after
      the first starts with a breadcrumb line naming the source file and section.
  python3 page_output.py json <in.json|in.sarif> <out> [--max 150]
      Rewrites JSON (SARIF included) with one array element per line. Still valid JSON;
      the script checks it parses back to the same value. Exits 1 if it is still too long.
Standard library only.
"""
import argparse
import json
import re
import sys
from pathlib import Path

HEADING = re.compile(r"^#{1,3} ")


def blocks(lines):
    """Runs of lines that each start at a heading (the first run may not)."""
    cur = []
    for line in lines:
        if HEADING.match(line) and cur:
            yield cur
            cur = []
        cur.append(line)
    if cur:
        yield cur


def page_markdown(lines, name, limit):
    """Return a list of parts, each a list of lines no longer than limit."""
    parts, cur, section = [], [], ""
    budget = limit - 2  # room for the breadcrumb and a blank line
    for blk in blocks(lines):
        if blk[0].startswith("## "):
            section = blk[0][3:].strip()
        if len(blk) > budget:
            raise ValueError(f"section longer than {budget} lines, cannot split: {blk[0]}")
        if cur and len(cur) + len(blk) > budget:
            parts.append(cur)
            cur = [f"_Part of {name}, section: {section}_", ""]
        cur += blk
    if cur:
        parts.append(cur)
    return parts


def compact(value, indent=0):
    """JSON text with objects expanded and arrays of objects one element per line."""
    pad = " " * indent
    if isinstance(value, dict) and value:
        items = [f"{pad} {json.dumps(k)}: {compact(v, indent + 1)}" for k, v in value.items()]
        return "{\n" + ",\n".join(items) + "\n" + pad + "}"
    if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
        if len(value) == 1 and len(json.dumps(value[0])) > 400:
            return "[\n" + pad + " " + compact(value[0], indent + 1) + "\n" + pad + "]"
        rows = [pad + " " + json.dumps(v, ensure_ascii=False) for v in value]
        return "[\n" + ",\n".join(rows) + "\n" + pad + "]"
    return json.dumps(value, ensure_ascii=False)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("mode", choices=("md", "json"))
    ap.add_argument("src")
    ap.add_argument("out")
    ap.add_argument("--prefix", default="report")
    ap.add_argument("--max", type=int, default=150)
    a = ap.parse_args(argv)
    if a.mode == "md":
        lines = Path(a.src).read_text(encoding="utf-8").splitlines()
        try:
            parts = page_markdown(lines, Path(a.src).name, a.max)
        except ValueError as err:
            sys.exit(f"ERROR {err}")
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        for i, part in enumerate(parts, 1):
            (out / f"{a.prefix}-{i:02d}.md").write_text("\n".join(part).rstrip() + "\n",
                                                        encoding="utf-8")
        print(f"{len(parts)} parts written to {out}")
        return 0
    data = json.loads(Path(a.src).read_text(encoding="utf-8"))
    text = compact(data) + "\n"
    if json.loads(text) != data:
        sys.exit("ERROR compact JSON does not round-trip")
    Path(a.out).write_text(text, encoding="utf-8")
    count = text.count("\n")
    print(f"{a.out}: {count} lines")
    return 1 if count > a.max else 0


if __name__ == "__main__":
    sys.exit(main())
