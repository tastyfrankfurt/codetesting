#!/usr/bin/env python3
"""Seed a draft data-flow map from a target tree.

The seed is recall first: regex signatures (scripts/signatures/*.json) mark every line
that looks like an entry point, source, sink, sanitiser or outbound call. The model then
confirms candidates, traces flows and finalises. Target files are read as text only.

Usage:
  python3 seed_map.py <target-root> <target-slug> [-o OUT.json]

Writes the draft map: every key of shared/dataflow-map-format.md with `flows` empty,
plus an `index` key (functions, url literals, skipped files) that finalise_map.py drops.
"""
import argparse
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan_lib as sl  # noqa: E402
from finalise_map import dump_map  # noqa: E402

EXTERNAL_KINDS = {"http-request", "socket-connect", "download-exec"}
PREFIX = {"sources": "src", "sinks": "snk", "sanitisers": "san"}


class Seeder:
    def __init__(self, slug):
        self.sensitive = sl.load_sensitive()
        self.counts = Counter()
        self.map = {"target": slug, "languages": [], "entry_points": [], "sources": [],
                    "sinks": [], "sanitisers": [], "flows": [], "external_calls": [],
                    "unreached": [], "notes": [],
                    "index": {"functions": [], "url_literals": [], "skipped": []}}
        self.tokens = Counter()
        self.defs = Counter()
        self.entry_funcs = set()
        self.seen_entries = set()

    def new_id(self, prefix):
        self.counts[prefix] += 1
        return f"{prefix}-{self.counts[prefix]}"

    def node(self, prefix, kind, rel, num, func, text, hints):
        return {"id": self.new_id(prefix), "kind": kind, "file": rel, "line": num,
                "function": func, "expr": text.strip()[:160], "cwe_hints": hints}

    def scan_file(self, rel, lang, lines, sig, hints):
        funcs = sl.functions(lang, lines, sig)
        for func in funcs:
            self.defs[func["name"]] += 1
            self.map["index"]["functions"].append(dict(func, file=rel))
        for num, line in enumerate(lines, 1):
            if not line.strip() or sl.is_comment(line, sig):
                continue
            self.tokens.update(sl.IDENT.findall(line))
            for url in sl.URL_RX.findall(line) + sl.IP_RX.findall(line):
                self.map["index"]["url_literals"].append({"file": rel, "line": num, "value": url})
            func = sl.enclosing(funcs, num)
            self.match_entries(rel, num, line, sig, funcs, func)
            for section, prefix in PREFIX.items():
                for item in sig[section]:
                    if not item["rx"].search(line):
                        continue
                    kind = item["kind"]
                    tags = hints.get(kind, []) if section == "sinks" else []
                    self.map[section].append(self.node(prefix, kind, rel, num, func, line, tags))
                    if section == "sinks" and kind in EXTERNAL_KINDS:
                        self.map["external_calls"].append(
                            self.node("ext", kind, rel, num, func, line, tags))
                    break  # one candidate per section per line
            if self.sensitive["rx"].search(line):
                kind = self.sensitive["kind"]
                self.map["sources"].append(
                    self.node("src", kind, rel, num, func, line, hints.get(kind, [])))

    def match_entries(self, rel, num, line, sig, funcs, func):
        for item in sig["entry_points"]:
            match = item["rx"].search(line)
            if not match:
                continue
            attach, name, at = item.get("attach", "here"), func, num
            if attach == "next-def":
                target = sl.next_def(funcs, num)
                if not target:
                    continue
                name, at = target["name"], target["line"]
            elif attach == "module":
                name = "<module>"
            if "name" in match.re.groupindex and match.group("name"):
                name = match.group("name").split(".")[-1]
            self.entry_funcs.add(name)
            if (rel, at, name) in self.seen_entries:
                continue
            self.seen_entries.add((rel, at, name))
            self.map["entry_points"].append({"id": self.new_id("ep"), "file": rel, "line": at,
                                             "function": name, "kind": item["kind"]})

    def unreached(self):
        """Functions whose name never appears outside their own definitions."""
        for func in self.map["index"]["functions"]:
            name = func["name"]
            if name in self.entry_funcs or name in sl.IMPLICIT_NAMES or name.startswith("__"):
                continue
            if name.startswith("test") or name.startswith("Test"):
                continue
            if self.tokens[name] <= self.defs[name]:
                self.map["unreached"].append({
                    "id": self.new_id("dead"), "kind": "unreferenced-function",
                    "file": func["file"], "line": func["line"], "function": name,
                    "expr": f"def {name} (no reference found by name)", "cwe_hints": ["CWE-561"]})


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", type=Path)
    parser.add_argument("slug")
    parser.add_argument("-o", "--out", type=Path)
    args = parser.parse_args()
    if not args.root.is_dir():
        sys.exit(f"not a directory: {args.root}")
    sigs, hints = sl.load_signatures(), sl.load_cwe_hints()
    files, skipped = sl.walk(args.root, sigs)
    seeder = Seeder(args.slug)
    for rel, lang, lines in files:
        seeder.scan_file(rel, lang, lines, sigs[lang], hints)
    seeder.unreached()
    out = seeder.map
    out["languages"] = sorted({lang for _, lang, _ in files})
    out["index"]["skipped"] = skipped
    out["notes"] = [
        "SEED: every node is a regex candidate. Confirm, fix kind or delete each one.",
        "SEED: flows are empty. Trace them per skills/dataflow-mapper/rules/tracing.md.",
        "SEED: unreached is by-name only. Check reflection, callbacks, exports, config."]
    text = dump_map(out)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    tally = {k: len(out[k]) for k in ("entry_points", "sources", "sinks", "sanitisers",
                                      "external_calls", "unreached")}
    print(f"seeded {len(files)} files {out['languages']}: {tally}, "
          f"{len(out['index']['url_literals'])} url literals", file=sys.stderr)


if __name__ == "__main__":
    main()
