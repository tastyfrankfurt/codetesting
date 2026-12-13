#!/usr/bin/env python3
"""Check the workspace follows its structure rules.

Rules:
  - Every tracked text file is 150 lines or fewer.
  - Every CONTEXT.md is 80 lines or fewer (ICM routing limit).
  - Every skill folder has a SKILL.md with name and description front matter.
  - No em dashes anywhere.
  - No unresolved {{PLACEHOLDERS}} (warning by default, error with --strict).
  - Harness adapters match their sources (see tools/sync_adapters.py).

Usage: python3 tools/check_structure.py [--strict]
Exit code 0 when clean, 1 when any error is found.
"""
import re
import sys
from pathlib import Path

import sync_adapters

ROOT = Path(__file__).resolve().parent.parent
MAX_LINES = 150
MAX_CONTEXT_LINES = 80
TEXT_SUFFIXES = {".md", ".py", ".json", ".yaml", ".yml", ".txt", ".toml"}
SKIP_DIRS = {".git", "targets", "__pycache__", ".venv", "output"}
PLACEHOLDER = re.compile(r"\{\{[A-Z0-9_]+\}\}")
EM_DASH = chr(0x2014)
# Files that document the placeholder syntax itself.
PLACEHOLDER_DOC_FILES = {"setup/questionnaire.md", "tools/check_structure.py"}


def text_files():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.suffix in TEXT_SUFFIXES or path.name == ".gitignore":
            yield path, rel.as_posix()


def check_skills(errors):
    skills_dir = ROOT / "skills"
    if not skills_dir.is_dir():
        return
    for skill in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
        entry = skill / "SKILL.md"
        rel = entry.relative_to(ROOT).as_posix()
        if not entry.is_file():
            errors.append(f"{skill.relative_to(ROOT).as_posix()}: missing SKILL.md")
            continue
        head = entry.read_text(encoding="utf-8").split("---")
        front = head[1] if len(head) > 2 else ""
        for key in ("name:", "description:"):
            if key not in front:
                errors.append(f"{rel}: front matter missing '{key[:-1]}'")


def main():
    strict = "--strict" in sys.argv[1:]
    errors, warnings = [], []
    for path, rel in text_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        lines = text.count("\n") + (0 if text.endswith("\n") or not text else 1)
        limit = MAX_CONTEXT_LINES if path.name == "CONTEXT.md" else MAX_LINES
        if lines > limit:
            errors.append(f"{rel}: {lines} lines (limit {limit})")
        if EM_DASH in text:
            errors.append(f"{rel}: contains an em dash")
        if rel not in PLACEHOLDER_DOC_FILES:
            found = sorted(set(PLACEHOLDER.findall(text)))
            if found:
                msg = f"{rel}: unresolved {', '.join(found)}"
                (errors if strict else warnings).append(msg)
    check_skills(errors)
    errors.extend(sync_adapters.check())

    for msg in warnings:
        print(f"WARN  {msg}")
    for msg in errors:
        print(f"ERROR {msg}")
    if not errors:
        print(f"OK    structure checks passed ({len(warnings)} warnings)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
