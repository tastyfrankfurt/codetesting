#!/usr/bin/env python3
"""Validate a SARIF file: built-in consistency checks, plus the official 2.1.0 JSON schema
when a schema file is given and the `jsonschema` package is installed.

Usage:
  python3 validate_sarif.py REPORT.sarif [--schema sarif-schema-2.1.0.json]

Get the official schema (OASIS, errata01) once, outside the repo:
  curl -sSfLo /tmp/sarif-schema-2.1.0.json \
    https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json
Exit code 0 when valid, 1 when any check fails.
"""
import argparse
import json
import sys
from pathlib import Path


def builtin_checks(sarif):
    errors = []
    if sarif.get("version") != "2.1.0":
        errors.append("version must be '2.1.0'")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        return errors + ["runs must be a non-empty array"]
    for r, run in enumerate(runs):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        rule_ids = [rule.get("id") for rule in rules]
        if len(rule_ids) != len(set(rule_ids)):
            errors.append(f"runs[{r}]: duplicate rule ids")
        taxa = {t["id"] for tax in run.get("taxonomies", []) for t in tax.get("taxa", [])}
        for i, res in enumerate(run.get("results", [])):
            where = f"runs[{r}].results[{i}]"
            idx = res.get("ruleIndex")
            if idx is not None and (idx >= len(rules) or rules[idx].get("id") != res.get("ruleId")):
                errors.append(f"{where}: ruleIndex does not point at ruleId {res.get('ruleId')}")
            if not res.get("message", {}).get("text"):
                errors.append(f"{where}: message.text is empty")
            for loc in res.get("locations", []):
                region = loc.get("physicalLocation", {}).get("region", {})
                if region.get("startLine", 1) < 1:
                    errors.append(f"{where}: startLine must be 1 or more")
            for taxon in res.get("taxa", []):
                if taxon.get("id") not in taxa:
                    errors.append(f"{where}: taxon {taxon.get('id')} missing from run taxonomies")
            for flow in res.get("codeFlows", []):
                for thread in flow.get("threadFlows", []):
                    if not thread.get("locations"):
                        errors.append(f"{where}: threadFlow has no locations")
    return errors


def schema_checks(sarif, schema_path):
    try:
        import jsonschema
    except ImportError:
        return None, "jsonschema not installed, schema check skipped (pip install jsonschema)"
    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    validator = jsonschema.Draft4Validator(schema)
    errors = [f"schema: {'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
              for e in sorted(validator.iter_errors(sarif), key=lambda e: list(e.absolute_path))]
    return errors, None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sarif")
    parser.add_argument("--schema", help="path to the official sarif-schema-2.1.0.json")
    args = parser.parse_args(argv)
    sarif = json.loads(Path(args.sarif).read_text(encoding="utf-8"))
    errors = builtin_checks(sarif)
    if args.schema:
        found, note = schema_checks(sarif, args.schema)
        if note:
            print(f"WARN  {note}")
        errors += found or []
    for msg in errors:
        print(f"ERROR {msg}")
    if not errors:
        checked = "built-in and schema" if args.schema else "built-in"
        print(f"OK    {args.sarif} passed {checked} checks")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
