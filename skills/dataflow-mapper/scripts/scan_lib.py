"""Shared helpers for the data-flow mapper scripts.

Reads target files as text only. Nothing here imports, compiles or runs target code.
Python targets are parsed with `ast.parse`, which executes nothing. Standard library, 3.8+.
"""
import ast
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIG_DIR = HERE / "signatures"
SECTIONS = ("entry_points", "sources", "sinks", "sanitisers")
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "dist",
             "build", "target", "__pycache__", ".venv", "venv", "bin", "obj", ".idea"}
MAX_BYTES = 1_500_000
IDENT = re.compile(r"[A-Za-z_$][\w$]*")
URL_RX = re.compile(r"\b(?:https?|ftp|wss?|ldap|rmi)://[^\s'\"`<>)\]]+")
STRINGS = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
IP_RX = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# Names a runtime or framework calls implicitly. Never report these as unreached.
IMPLICIT_NAMES = {"main", "init", "setup", "teardown", "handler", "ServeHTTP", "toString",
                  "equals", "hashCode", "finalize", "Dispose", "Finalize", "Main", "run",
                  "call", "drop", "fmt", "default", "new", "from", "constructor",
                  "componentDidMount", "render", "GET", "POST", "PUT", "DELETE", "PATCH"}


def load_signatures():
    """Return {language: signature dict} with compiled regexes."""
    sigs = {}
    for path in sorted(SIG_DIR.glob("*.json")):
        if path.stem in ("cwe-hints", "sensitive-fields"):
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        for section in SECTIONS:
            for item in data.get(section, []):
                item["rx"] = re.compile(item["re"])
        data["def_rx"] = [re.compile(r) for r in data.get("function_def", [])]
        data["comment"] = tuple(data.get("comment", []))
        sigs[data["language"]] = data
    return sigs


def load_sensitive():
    """The language-neutral sensitive-field signature: {kind, rx}."""
    data = json.loads((SIG_DIR / "sensitive-fields.json").read_text(encoding="utf-8"))
    return {"kind": data["kind"], "rx": re.compile(data["re"])}


def load_cwe_hints():
    data = json.loads((SIG_DIR / "cwe-hints.json").read_text(encoding="utf-8"))
    data.pop("_about", None)
    return data


def walk(root, sigs):
    """Yield (relative path, language, lines) for each source file. Return skips too."""
    by_ext = {ext: lang for lang, d in sigs.items() for ext in d["extensions"]}
    files, skipped = [], []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts[:-1]):
            continue
        if not path.is_file() or path.is_symlink():
            continue
        lang = by_ext.get(path.suffix.lower())
        if not lang:
            continue
        if path.stat().st_size > MAX_BYTES or ".min." in path.name:
            skipped.append({"file": rel.as_posix(), "reason": "too large or minified"})
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        files.append((rel.as_posix(), lang, text.splitlines()))
    return files, skipped


def python_functions(lines):
    """Exact function spans for Python using the ast module (no execution)."""
    try:
        tree = ast.parse("\n".join(lines))
    except (SyntaxError, ValueError):
        return None
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", None) or node.lineno
            out.append({"name": node.name, "line": node.lineno, "end": end})
    return sorted(out, key=lambda f: f["line"])


def brace_end(lines, start, limit=4):
    """Line where the brace block opened at or just after `start` closes, else None."""
    depth, opened = 0, False
    for num in range(start, len(lines) + 1):
        for char in STRINGS.sub('""', lines[num - 1]):
            if char == "{":
                depth, opened = depth + 1, True
            elif char == "}":
                depth -= 1
        if opened and depth <= 0:
            return num
        if not opened and num - start >= limit:
            return None
    return len(lines) if opened else None


def functions(lang, lines, sig):
    """Return [{name, line, end}] for the file. Brace languages use brace matching
    (approximate: braces in comments or raw strings can confuse it). Without a brace
    block, a function is taken to end where the next definition starts."""
    if lang == "python":
        found = python_functions(lines)
        if found is not None:
            return found
    out = []
    for num, line in enumerate(lines, 1):
        if line.strip().startswith(sig["comment"]):
            continue
        for rx in sig["def_rx"]:
            match = rx.search(line)
            if match:
                out.append({"name": match.group("name"), "line": num, "end": len(lines)})
                break
    for cur, nxt in zip(out, out[1:]):
        cur["end"] = nxt["line"] - 1
    for func in out:
        func["end"] = brace_end(lines, func["line"]) or func["end"]
    return out


def enclosing(funcs, num):
    """Name of the innermost function containing line `num`, else '<module>'."""
    best = None
    for func in funcs:
        if func["line"] <= num <= func["end"]:
            if best is None or func["line"] >= best["line"]:
                best = func
    return best["name"] if best else "<module>"


def next_def(funcs, num, window=8):
    """First function defined within `window` lines after a decorator or annotation."""
    for func in funcs:
        if num <= func["line"] <= num + window:
            return func
    return None


def is_comment(line, sig):
    return line.strip().startswith(sig["comment"])
