"""Family lookups for hunters and the orchestrator, read from knowledge/juliet.

The family table in `knowledge/juliet/cwe-taxonomy.md` and the sink kind table in
`knowledge/juliet/source-sink-kinds.md` stay the single home for these facts. This
module parses them so scripts never carry a second copy. Standard library only.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TAXONOMY = ROOT / "knowledge" / "juliet" / "cwe-taxonomy.md"
KINDS = ROOT / "knowledge" / "juliet" / "source-sink-kinds.md"
CWE_DIR = ROOT / "knowledge" / "cwe"
HUNTER_DIR = ROOT / "stages" / "03-hunt" / "hunters"
ALWAYS = ("dead-code", "malicious-code", "external-calls")
# Families that review entry points rather than flows (taxonomy "Choosing hunters", rule 5).
ENTRY_FAMILIES = ("access-control",)
REACHABLE_ENTRY_KINDS = ("http-route", "serverless", "event")
# CWEs the mapper hints that the taxonomy table does not list yet. Each goes to the
# closest family by sink kind (taxonomy "Choosing hunters", rule 4). Research should
# move these into the table; until then every plan names them in its notes.
UNPLACED = {"CWE-94": "injection", "CWE-95": "injection", "CWE-1336": "injection",
            "CWE-73": "path-and-files", "CWE-798": "crypto-and-secrets",
            "CWE-120": "memory-buffers", "CWE-787": "memory-buffers",
            "CWE-489": "dead-code", "CWE-295": "external-calls"}
ROW = re.compile(r"^\|\s*`(?P<file>[\w-]+)(?:/|\.md)`\s*\|\s*(?P<hunter>[\w-]+)[^|]*\|(?P<cwes>[^|]+)\|")
KIND_ROW = re.compile(r"^\|\s*(?P<kinds>`[^|]+)\|[^|]*\|\s*(?P<fams>[^|]+)\|\s*$")


def norm_cwe(value):
    """'CWE-078', 'cwe-78', '78' -> 'CWE-78'. Returns '' for anything else."""
    match = re.search(r"(\d+)", str(value or ""))
    return f"CWE-{int(match.group(1))}" if match else ""


def cwe_families():
    """Return {'CWE-78': ['injection'], 'CWE-319': ['crypto-and-secrets', 'external-calls']}."""
    out = {}
    for line in TAXONOMY.read_text(encoding="utf-8").splitlines():
        match = ROW.match(line)
        if not match:
            continue
        hunter = match.group("hunter")
        for num in re.findall(r"\b(\d{2,4})\b", match.group("cwes")):
            fams = out.setdefault(f"CWE-{int(num)}", [])
            if hunter not in fams:
                fams.append(hunter)
    return out


def family_names():
    """Every hunter named in the taxonomy table, in table order."""
    names = []
    for line in TAXONOMY.read_text(encoding="utf-8").splitlines():
        match = ROW.match(line)
        if match and match.group("hunter") not in names:
            names.append(match.group("hunter"))
    return names


def kind_families():
    """Return {'os-command': ['injection'], 'download-exec': ['external-calls', ...]}."""
    out = {}
    text = KINDS.read_text(encoding="utf-8")
    section = text.split("## Sink kinds", 1)[-1].split("## Sanitiser kinds", 1)[0]
    for line in section.splitlines():
        match = KIND_ROW.match(line)
        if not match:
            continue
        cell = re.sub(r"\([^)]*\)", "", match.group("fams"))
        fams = [f.strip() for f in cell.split(",")]
        fams = [f for f in fams if f and f != "Family"]
        for kind in re.findall(r"`([\w-]+)`", match.group("kinds")):
            out[kind] = ["resource-and-errors" if f == "resource" else f for f in fams]
    return out


def families_for(cwe, kind=None, table=None):
    """Families that own a CWE hint, falling back to UNPLACED and then the sink kind.
    Returns (families, how) where how is 'table', 'unplaced', 'kind' or 'none'."""
    table = table if table is not None else cwe_families()
    cwe = norm_cwe(cwe)
    if cwe in table:
        return table[cwe], "table"
    if cwe in UNPLACED:
        return [UNPLACED[cwe]], "unplaced"
    if kind:
        fams = kind_families().get(kind)
        if fams:
            return fams, "kind"
    return [], "none"


def knowledge_file(family):
    """Path of knowledge/cwe/<family>/index.md, or None while it is not written yet."""
    path = CWE_DIR / family / "index.md"
    return path if path.is_file() else None


SUB_ROW = re.compile(r"^\|\s*`(?P<path>[\w./-]+\.md)`\s*\|(?P<cwes>[^|]*)\|(?P<kinds>[^|]*)\|")


def subfiles(family):
    """Rows of the index's Sub-files table: [{path, cwes, kinds, owner}], paths from ROOT.
    A row whose path starts with ../ is owned by another family and only referenced here."""
    index = knowledge_file(family)
    if not index:
        return []
    text = index.read_text(encoding="utf-8").split("## Sub-files", 1)[-1].split("\n## ", 1)[0]
    rows = []
    for line in text.splitlines():
        match = SUB_ROW.match(line)
        if not match:
            continue
        path = (index.parent / match.group("path")).resolve()
        rows.append({"path": str(path.relative_to(ROOT)), "owner": path.parent.name,
                     "cwes": {f"CWE-{int(n)}" for n in re.findall(r"\d+", match.group("cwes"))},
                     "kinds": set(re.findall(r"[a-z]+(?:-[a-z]+)+", match.group("kinds"))),
                     "exists": path.is_file()})
    return rows


def hunter_context(family):
    path = HUNTER_DIR / family / "CONTEXT.md"
    return path if path.is_file() else None


def node_index(dmap):
    """{id: (section, node)} for every node list in a data-flow map."""
    out = {}
    for section in ("entry_points", "sources", "sinks", "sanitisers", "external_calls", "unreached"):
        for node in dmap.get(section, []):
            if isinstance(node, dict) and "id" in node:
                out[node["id"]] = (section, node)
    return out


def node_families(node, table=None):
    """Families any hint on this node maps to, plus the sink kind's own family."""
    fams = []
    for hint in node.get("cwe_hints", []) or []:
        for fam in families_for(hint, node.get("kind"), table)[0]:
            if fam not in fams:
                fams.append(fam)
    for fam in kind_families().get(node.get("kind"), []):
        if fam not in fams:
            fams.append(fam)
    return fams
