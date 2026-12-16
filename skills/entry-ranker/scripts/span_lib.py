"""Find handler bodies and the functions they call, as file line spans. Text only.

Builds one definition index over the target (name -> spans) from the mapper's function
finder plus the member-assignment shapes it does not cover (`this.name = (req) => {`,
`name: function (`), then resolves a route's handler and its one-hop callees.
"""
import re
import sys
from pathlib import Path

MAPPER = Path(__file__).resolve().parents[2] / "dataflow-mapper" / "scripts"
sys.path.insert(0, str(MAPPER))
import scan_lib as sl  # noqa: E402

EXTRA_DEFS = [
    re.compile(r"\bthis\.(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\(|[\w$]+\s*=>)"),
    re.compile(r"^\s*(?P<name>[A-Za-z_$][\w$]*)\s*:\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>)"),
    re.compile(r"\b(?:exports|module\.exports)\.(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
               r"(?:function\b|\()"),
    re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?(?P<name>\w+)\s*\("),
]
CALL = re.compile(r"(?<![\w$])(?P<name>[A-Za-z_$][\w$]*)\s*\(")
NOT_CALLS = {"if", "for", "while", "switch", "catch", "return", "function", "typeof", "new",
             "require", "super", "print", "len", "str", "int", "isinstance", "def", "func",
             "render", "send", "json", "redirect", "next", "callback", "cb", "done", "then",
             "push", "map", "filter", "forEach", "get", "set", "log", "error", "parseInt"}
REQUEST_ARG = re.compile(r"\(\s*(?:req|request|ctx|c|w|r|event)\b|\b(?:res|response|ResponseWriter|"
                         r"HttpServletRequest|HttpRequest|Request|Context)\b")
REDIRECT = re.compile(r"(?i)redirect|Location")
NOSQL = re.compile(r"\$where|\.find(?:One)?\(|\.aggregate\(|\.update(?:One|Many)?\(|collection|mongo")
MAX_DEFS_PER_NAME = 3
FALLBACK_SPAN = 40


class Target:
    """Lines of every source file plus a definition index, built once per run."""

    def __init__(self, root):
        self.sigs = sl.load_signatures()
        files, _ = sl.walk(Path(root), self.sigs)
        self.lines = {rel: lines for rel, _, lines in files}
        self.lang = {rel: lang for rel, lang, _ in files}
        self.defs = {}
        for rel, lang, lines in files:
            spans = {(f["name"], f["line"]): f["end"] for f in sl.functions(lang, lines, self.sigs[lang])}
            for num, text in enumerate(lines, 1):
                for rx in EXTRA_DEFS:
                    match = rx.search(text)
                    if match and (match.group("name"), num) not in spans:
                        end = sl.brace_end(lines, num) or min(len(lines), num + FALLBACK_SPAN)
                        spans[(match.group("name"), num)] = end
                        break
            for (name, start), end in spans.items():
                self.defs.setdefault(name, []).append({"file": rel, "line": start, "end": end})

    def text(self, span):
        lines = self.lines.get(span["file"], [])
        return "\n".join(lines[span["line"] - 1:span["end"]])

    def resolve(self, name, prefer_file=None):
        """Spans defining `name`, the route's own file last, capped for common names."""
        found = self.defs.get(name, [])
        found = sorted(found, key=lambda s: (not self.takes_request(s), s["file"] == prefer_file,
                                             s["file"], s["line"]))
        return found[:MAX_DEFS_PER_NAME]

    def takes_request(self, span):
        """True when the definition's first lines name a request, response or context object."""
        head = " ".join(self.lines[span["file"]][span["line"] - 1:span["line"] + 1])
        return bool(REQUEST_ARG.search(head))

    def in_block_comment(self, file, line):
        """True when `line` sits inside a /* ... */ block (commented-out routes)."""
        text = "\n".join(self.lines.get(file, [])[:line - 1])
        return text.count("/*") > text.count("*/")

    def handler_span(self, entry, route):
        """Span of the handler body: inline block, named function, or the entry's own def."""
        file, line = entry["file"], entry["line"]
        lines = self.lines.get(file, [])
        if route["inline"]:
            end = sl.brace_end(lines, line, limit=2) or min(len(lines), line + FALLBACK_SPAN)
            return {"file": file, "line": line, "end": end}, "inline"
        name = re.split(r"[.:]+", route["handler"])[-1] if route["handler"] else ""
        if name:
            spans = self.resolve(name, prefer_file=None)
            if spans:
                return spans[0], name
        for span in self.defs.get(entry.get("function", ""), []):
            if span["file"] == file and span["line"] <= line <= span["end"] + 8:
                if span["line"] >= line or not route["path"]:
                    return span, entry["function"]
        nxt = [s for spans in self.defs.values() for s in spans
               if s["file"] == file and line <= s["line"] <= line + 8]
        if nxt:
            return min(nxt, key=lambda s: s["line"]), "next definition"
        return None, name or "unresolved"

    def callees(self, span, skip):
        """One-hop callee spans defined in the target, excluding the handler itself."""
        out, seen = [], {skip}
        for match in CALL.finditer(self.text(span)):
            name = match.group("name")
            if name in seen or name in NOT_CALLS:
                continue
            seen.add(name)
            for target in self.resolve(name):
                if (target["file"], target["line"]) != (span["file"], span["line"]):
                    out.append(dict(target, name=name))
        return out

    def global_auth(self, file, before_line):
        """Name of an app-wide auth middleware registered above the route, if any."""
        rx = re.compile(r"\.use\(\s*(?!['\"`])([\w.$]+)\s*\)")
        for text in self.lines.get(file, [])[:before_line - 1]:
            match = rx.search(text)
            if match and re.search(r"(?i)auth|login|logged|jwt|passport|protect|guard",
                                   match.group(1)):
                return match.group(1)
        return ""


def nodes_in(spans, nodes):
    """Map nodes whose file and line fall inside any of the spans."""
    return [n for n in nodes for s in spans
            if n.get("file") == s["file"] and s["line"] <= n.get("line", 0) <= s["end"]]


def sub_kind(node):
    """Split two broad mapper kinds so payloads and weights fit: redirects and NoSQL."""
    kind, expr = node.get("kind", ""), node.get("expr", "")
    if kind == "http-response" and REDIRECT.search(expr):
        return "redirect"
    if kind == "sql-query" and NOSQL.search(expr):
        return "nosql-query"
    return kind
