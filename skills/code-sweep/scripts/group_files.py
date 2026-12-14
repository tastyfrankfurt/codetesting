#!/usr/bin/env python3
"""Group a target's source files into chunks of related files for the map-independent sweep.

Usage:
  python3 skills/code-sweep/scripts/group_files.py targets/<project> [--map <dataflow.json>]
      [--budget 2500] [--exclude tests] [-o stages/03-hunt/output/<slug>-sweep-chunks.json]

Theori's AIxCC method (knowledge/aixcc/context-gathering.md), plus definitions: a file
joins a chunk when it defines a name the chunk uses, uses a name the chunk defines, or
shares rare names with it. One language per chunk, under a line budget. With --map each
file lists the lines the map holds; chunks with the most unmapped lines come first.
Reads files as text only, never runs target code. Standard library, Python 3.8+.
"""
import argparse, json, re, sys  # noqa: E401
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "skills" / "dataflow-mapper" / "scripts"))
sys.path.insert(0, str(ROOT / "skills" / "hunter-kit" / "scripts"))
from scan_lib import load_signatures, walk  # noqa: E402
from families import node_index  # noqa: E402

TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{3,}")
COMMON_SHARE = 0.5  # a name in more than half the files links nothing
TEST_PARTS = {"test", "tests", "spec", "specs", "__tests__", "testdata", "fixtures", "examples"}


def mapped_lines(dmap):
    """{file: sorted lines} for every node in the map."""
    out = defaultdict(set)
    for _, node in node_index(dmap or {}).values():
        if node.get("file") and isinstance(node.get("line"), int):
            out[node["file"]].add(node["line"])
    return {f: sorted(v) for f, v in out.items()}


def is_test(rel):
    *dirs, name = rel.lower().split("/")
    return bool(TEST_PARTS & set(dirs)) or bool(re.search(r"(^|[._-])(test|spec)s?[._-]", name))


def defined_names(rel, lines, sig):
    """Function names a file defines, plus its own stem ("import coupons" names coupons.py)."""
    names = {Path(rel).stem}
    for line in lines:
        for rx in sig.get("def_rx", []):
            match = rx.match(line)
            if match and match.groupdict().get("name"):
                names.add(match.group("name"))
    return names


def best(chunk_uses, chunk_defs, pending, idx, fits):
    """Score pending files by links to the chunk: a name one side defines and the other
    uses counts 3 (split across files that define it); a shared rare name counts less."""
    score = defaultdict(float)
    for t in chunk_uses:
        for r in idx["definers"].get(t, ()):
            if r in pending:
                score[r] += 3.0 / len(idx["definers"][t])
        for r in idx["by_token"].get(t, ()):
            if r in pending:
                score[r] += 1.0 / (idx["count"][t] - 1)
    for t in chunk_defs:
        for r in idx["by_token"].get(t, ()):
            if r in pending:
                score[r] += 3.0 / len(idx["by_token"][t])
    ranked = sorted(score, key=lambda r: (-score[r], r))
    return next((r for r in ranked if fits(r)), None)


def group(files, budget, sigs):
    """files: [(rel, lang, lines)]. Return [(language, [rel, ...])]."""
    tokens = {rel: set(TOKEN.findall("\n".join(lines))) for rel, _, lines in files}
    defs = {rel: defined_names(rel, lines, sigs.get(lang, {})) for rel, lang, lines in files}
    count = defaultdict(int)
    for toks in tokens.values():
        for t in toks:
            count[t] += 1
    limit = max(2, int(len(files) * COMMON_SHARE))
    useful = {rel: {t for t in toks if 1 < count[t] <= limit} for rel, toks in tokens.items()}
    idx = {"count": count, "by_token": defaultdict(list), "definers": defaultdict(list)}
    for rel, toks in useful.items():
        for t in toks:
            idx["by_token"][t].append(rel)
    for rel, names in defs.items():
        for t in names:
            idx["definers"][t].append(rel)
    size = {rel: len(lines) for rel, _, lines in files}
    chunks = []
    for lang in sorted({lang for _, lang, _ in files}):
        left = sorted((rel for rel, lg, _ in files if lg == lang), key=lambda r: (-size[r], r))
        pending = set(left)
        while pending:
            seed = next(r for r in left if r in pending)
            chunk, used = [seed], size[seed]
            uses, made = set(tokens[seed]), set(defs[seed])
            pending.discard(seed)
            pick = best(uses, made, pending, idx, lambda r: used + size[r] <= budget)
            while pick:
                chunk.append(pick)
                used += size[pick]
                uses |= tokens[pick]
                made |= defs[pick]
                pending.discard(pick)
                pick = best(uses, made, pending, idx, lambda r: used + size[r] <= budget)
            chunks.append((lang, chunk))
    return chunks


def build(target, dmap=None, budget=2500, exclude_tests=False):
    sigs = load_signatures()
    files, skipped = walk(Path(target), sigs)
    if exclude_tests:
        skipped += [{"file": r, "reason": "test path (--exclude tests)"} for r, _, _ in files if is_test(r)]
        files = [f for f in files if not is_test(f[0])]
    known = mapped_lines(dmap)
    size = {rel: len(lines) for rel, _, lines in files}
    out = []
    for lang, chunk in group(files, budget, sigs):
        rows = [{"file": r, "lines": size[r], "mapped_lines": known.get(r, [])} for r in chunk]
        unmapped = sum(r["lines"] for r in rows if not r["mapped_lines"])
        out.append({"language": lang, "files": rows, "lines": sum(size[r] for r in chunk),
                    "unmapped_lines": unmapped})
    out.sort(key=lambda c: (-c["unmapped_lines"], -c["lines"]))
    return {"target": Path(target).name, "budget": budget, "map": bool(dmap),
            "excluded": "tests" if exclude_tests else "none", "skipped": skipped,
            "chunks": [dict(id=f"chunk-{n:02d}", **c) for n, c in enumerate(out, 1)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("target")
    parser.add_argument("--map", help="data-flow map, to list lines it already holds")
    parser.add_argument("--budget", type=int, default=2500, help="max source lines per chunk")
    parser.add_argument("--exclude", choices=["tests"], help="leave test paths out, and say so")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()
    dmap = json.loads(Path(args.map).read_text(encoding="utf-8")) if args.map else None
    result = build(args.target, dmap, args.budget, args.exclude == "tests")
    text = json.dumps(result, indent=1)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    print(f"{len(result['chunks'])} chunks -> {args.output}" if args.output else text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
