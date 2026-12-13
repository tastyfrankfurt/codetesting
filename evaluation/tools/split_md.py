#!/usr/bin/env python3
"""Split a long Markdown report into parts of at most MAX lines, cutting only at headings.

Usage: python3 split_md.py <report.md> <out_dir> [--prefix report] [--max 150]
Writes <prefix>-01.md, <prefix>-02.md ... Each part after the first starts with a
one-line breadcrumb naming the source report, so a reader can tell where it came from.
"""
import argparse
import re
from pathlib import Path

HEADING = re.compile(r"^#{1,3} ")


def blocks(lines):
    """Yield runs of lines that each start at a heading (the first may not)."""
    cur = []
    for line in lines:
        if HEADING.match(line) and cur:
            yield cur
            cur = []
        cur.append(line)
    if cur:
        yield cur


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("report")
    ap.add_argument("out_dir")
    ap.add_argument("--prefix", default="report")
    ap.add_argument("--max", type=int, default=150)
    a = ap.parse_args()
    src = Path(a.report).read_text().splitlines()
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    parts, cur, section = [], [], ""
    budget = a.max - 2  # room for the breadcrumb and a blank line
    for blk in blocks(src):
        if blk[0].startswith("## "):
            section = blk[0][3:].strip()
        if len(blk) > budget:
            raise SystemExit(f"block too long to split cleanly: {blk[0]}")
        if cur and len(cur) + len(blk) > budget:
            parts.append(cur)
            cur = [f"_Part of {Path(a.report).name}, section: {section}_", ""]
        cur += blk
    if cur:
        parts.append(cur)
    for i, p in enumerate(parts, 1):
        (out / f"{a.prefix}-{i:02d}.md").write_text("\n".join(p).rstrip() + "\n")
    print(f"{len(parts)} parts written to {out}")


if __name__ == "__main__":
    main()
