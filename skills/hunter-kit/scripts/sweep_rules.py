"""Checks for candidates written by the map-independent sweep (skills/code-sweep/).

A sweep finding has no family pair check yet, so it must name the family that owns it,
stay at medium confidence or below, and end its reasoning with a `Sweep check:` line.
Used by validate_candidates.py. Standard library only.
"""
import re

import families as fam

ID_RX = re.compile(r"^swp-\d{2,3}-\d{3}$")


def sweep_errors(item, where, table):
    """Return a list of error strings for one sweep finding."""
    errors = []
    if not ID_RX.match(str(item.get("id", ""))):
        errors.append(f"{where}: sweep ids are swp-<chunk number>-NNN, for example swp-01-003")
    family = item.get("family")
    if family not in fam.family_names():
        errors.append(f"{where}: 'family' must name the owning hunter from the taxonomy, got {family!r}")
    cwe = item.get("cwe", "")
    if not cwe and family not in fam.ALWAYS:
        errors.append(f"{where}: sweep findings for CWE families need a 'cwe'")
    elif cwe and family and table.get(fam.norm_cwe(cwe)) and family not in table[fam.norm_cwe(cwe)]:
        errors.append(f"{where}: taxonomy lists {cwe} under {table[fam.norm_cwe(cwe)]}, not {family}")
    if item.get("confidence") == "high":
        errors.append(f"{where}: sweep findings cap confidence at medium; triage may raise it")
    if "Sweep check:" not in str(item.get("reasoning", "")):
        errors.append(f"{where}: reasoning lacks the 'Sweep check:' line (skills/code-sweep/rules/chunk-review.md)")
    return errors
