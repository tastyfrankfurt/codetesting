#!/usr/bin/env python3
"""Rewrite a JSON file so each element of its long arrays sits on one line.

Keeps the file valid JSON (and valid SARIF) while fitting the 150-line rule.
Usage: python3 compact_json.py <in.json> <out.json>
Arrays of objects are written one object per line; everything else stays compact.
"""
import json
import sys


def dump(value, indent=0):
    pad = " " * indent
    if isinstance(value, dict):
        if not value:
            return "{}"
        items = [f'{pad} {json.dumps(k)}: {dump(v, indent + 1)}' for k, v in value.items()]
        return "{\n" + ",\n".join(items) + "\n" + pad + "}"
    if isinstance(value, list) and value and all(isinstance(v, dict) for v in value):
        if len(value) == 1 and len(json.dumps(value[0])) > 400:
            return "[\n" + pad + " " + dump(value[0], indent + 1) + "\n" + pad + "]"
        rows = [pad + " " + json.dumps(v, ensure_ascii=False) for v in value]
        return "[\n" + ",\n".join(rows) + "\n" + pad + "]"
    return json.dumps(value, ensure_ascii=False)


def main():
    src, dst = sys.argv[1], sys.argv[2]
    data = json.load(open(src))
    text = dump(data) + "\n"
    assert json.loads(text) == data
    open(dst, "w").write(text)
    print(f"{dst}: {text.count(chr(10))} lines")


if __name__ == "__main__":
    main()
