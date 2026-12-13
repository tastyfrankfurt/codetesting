#!/usr/bin/env python3
"""Find every textual reference to a name across a target, as evidence for or against reachability.

Usage:
  python3 skills/hunter-kit/scripts/xref.py <target-root> <name> [<name> ...] [--json]

For each name it lists whole-word hits in every text file (code, config, templates, build
files), split into `definitions`, `calls`, `strings` (name inside a quoted string, which may
be reflection, routing or config) and `other` (imports, assignments, callbacks). Comment
lines are reported separately and never count as a use. The dead-code hunter uses this to
show which call mechanisms it ruled out; family hunters use it to find callers of a sink's
function when the map has no flow to a lone sink. Reads files as text. Never runs them.
"""
import argparse
import json
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".venv", "venv",
             "dist", "build", "target", "bin", "obj"}
TEXT_EXT = {".py", ".pyw", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".c",
            ".h", ".cc", ".cpp", ".hpp", ".cs", ".go", ".rs", ".rb", ".php", ".json", ".yaml",
            ".yml", ".toml", ".ini", ".cfg", ".xml", ".html", ".j2", ".jinja", ".sh", ".gradle",
            ".properties", ".conf", ".txt", ".md", ".sql", ".vue", ".svelte"}
TEXT_NAMES = {"Makefile", "Dockerfile", "CMakeLists.txt", "Procfile", "setup.cfg"}
COMMENT = ("#", "//", "/*", "*", "--", "<!--")
DEF_RX = (r"(?:\bdef|\bfunction|\bfunc|\bfn|\bsub|\bclass|\binterface|\bstruct)\s+{n}\b"
          r"|^\s*(?:(?:const|let|var|static|final|public|private)\s+)*(?:[\w<>\[\]*]+\s+)?{n}\s*:?=(?!=)")
LABEL = {"definitions": "def", "calls": "call", "strings": "string", "other": "other",
         "comments": "comment"}


def text_files(root):
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]) or not path.is_file():
            continue
        if path.is_symlink() or path.stat().st_size > 2_000_000:
            continue
        if path.suffix.lower() in TEXT_EXT or path.name in TEXT_NAMES:
            yield rel.as_posix(), path


def classify(line, name):
    stripped = line.strip()
    if stripped.startswith(COMMENT):
        return "comments"
    if re.search(DEF_RX.format(n=re.escape(name)), line):
        return "definitions"
    quoted = re.search(r"""(['"`])[^'"`]*\b%s\b[^'"`]*\1""" % re.escape(name), line)
    if quoted:
        return "strings"
    if re.search(r"\b%s\s*\(" % re.escape(name), line):
        return "calls"
    return "other"


def scan(root, names):
    result = {n: {"definitions": [], "calls": [], "strings": [], "other": [], "comments": []}
              for n in names}
    patterns = {n: re.compile(r"(?<![\w$])%s(?![\w$])" % re.escape(n)) for n in names}
    for rel, path in text_files(root):
        text = path.read_text(encoding="utf-8", errors="replace")
        for num, line in enumerate(text.splitlines(), 1):
            for name, rx in patterns.items():
                if rx.search(line):
                    bucket = classify(line, name)
                    result[name][bucket].append({"file": rel, "line": num, "text": line.strip()[:160]})
    return result


def verdict(hits):
    uses = len(hits["calls"]) + len(hits["strings"]) + len(hits["other"])
    if not hits["definitions"]:
        return "no definition found"
    if uses == 0:
        return "no reference outside its definition"
    return f"{uses} reference(s) outside its definition"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("root")
    parser.add_argument("names", nargs="+")
    parser.add_argument("--json", action="store_true", help="print the full JSON result")
    args = parser.parse_args()
    root = Path(args.root)
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    result = scan(root, args.names)
    if args.json:
        print(json.dumps({n: dict(h, verdict=verdict(h)) for n, h in result.items()}, indent=1))
        return 0
    for name, hits in result.items():
        print(f"{name}: {verdict(hits)}")
        for bucket in ("definitions", "calls", "strings", "other", "comments"):
            for hit in hits[bucket]:
                print(f"  {LABEL[bucket]:<8} {hit['file']}:{hit['line']}  {hit['text']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
