"""Usage hints for routes: frontend references, access-log hits, OpenAPI paths. Text only.

None of these prove how often a route is used in production. They are hints that let a
reviewer put the routes real users touch first. Access logs, when supplied, dominate.
"""
import json
import math
import re
from pathlib import Path

LOG_LINE = re.compile(r"\"(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (?P<path>\S+) HTTP")
REF_LEAD = (r"(?:href|action|src|formaction|url|to|fetch|axios(?:\.\w+)?|\$\.(?:get|post|ajax)|"
            r"\.open|location(?:\.href)?|navigate|router\.push)\s*[=(:,]\s*\(?\s*['\"`]")
PARAM_SPLIT = re.compile(r":\w+|<[^>]+>|\{[^}]+\}|\*")
SKIP = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "test", "tests"}


def static_prefix(path):
    """The part of a route path before its first parameter: /allocations/:id -> /allocations/."""
    return PARAM_SPLIT.split(path, 1)[0] if path else ""


def route_regex(path):
    """Regex matching concrete request paths for a route pattern, query string ignored."""
    parts = PARAM_SPLIT.split(path)
    body = "[^/?#]+".join(re.escape(p) for p in parts)
    return re.compile("^" + body + r"/?(?:[?#].*)?$")


class Usage:
    def __init__(self, root, weights, access_log=None, openapi=None):
        self.weights = weights
        self.front = self._frontend_files(Path(root), weights)
        self.log_counts = self._log(access_log) if access_log else {}
        self.documented = self._openapi(openapi) if openapi else set()

    @staticmethod
    def _frontend_files(root, weights):
        exts = set(weights["frontend_extensions"])
        shared = set(weights["shared_layout_names"])
        out = []
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root)
            if any(p in SKIP for p in rel.parts[:-1]) or not path.is_file():
                continue
            if path.suffix.lower() in exts and ".min." not in path.name:
                text = path.read_text(encoding="utf-8", errors="replace")
                out.append((rel.as_posix(), path.stem.lower() in shared, text))
        return out

    @staticmethod
    def _log(log_path):
        counts = {}
        for line in Path(log_path).read_text(encoding="utf-8", errors="replace").splitlines():
            match = LOG_LINE.search(line)
            if match:
                key = (match.group("method"), match.group("path"))
                counts[key] = counts.get(key, 0) + 1
        return counts

    @staticmethod
    def _openapi(spec_path):
        text = Path(spec_path).read_text(encoding="utf-8", errors="replace")
        try:
            paths = json.loads(text).get("paths", {}).keys()
        except ValueError:
            paths = re.findall(r"^\s{0,4}(/[^\s:]*)\s*:", text, re.M)
        return {re.sub(r"\{[^}]+\}", "{}", p) for p in paths}

    def refs(self, path, route_file):
        """Count references in frontend files, excluding the file that registers the route."""
        prefix = static_prefix(path)
        if not prefix:
            return 0, 0
        tail = "" if prefix != path else r"(?:['\"`?#]|\{\{)"
        if prefix == "/":
            tail = r"['\"`?#]"
        rx = re.compile(REF_LEAD + re.escape(prefix) + tail)
        plain, shared = 0, 0
        for rel, is_shared, text in self.front:
            if rel == route_file:
                continue
            hits = len(rx.findall(text))
            shared += hits if is_shared else 0
            plain += 0 if is_shared else hits
        return plain, shared

    def log_hits(self, method, path):
        if not self.log_counts or not path:
            return 0
        rx = route_regex(path)
        verbs = set(method.split(",")) if method not in ("ANY", "ALL", "USE", "") else None
        return sum(n for (m, p), n in self.log_counts.items()
                   if rx.match(p) and (verbs is None or m in verbs))

    def is_documented(self, path):
        norm = PARAM_SPLIT.sub("{}", path or "")
        return norm in self.documented

    def score(self, method, path, route_file):
        plain, shared = self.refs(path, route_file)
        hits = self.log_hits(method, path)
        doc = self.is_documented(path)
        w = self.weights["usage"]
        value = (w["frontend_ref"] * math.log2(1 + plain) + w["shared_layout_ref"] * math.log2(1 + shared)
                 + w["log_hit"] * math.log2(1 + hits) + (w["documented"] if doc else 0))
        hints = {"frontend_refs": plain, "layout_refs": shared, "log_hits": hits, "documented": doc}
        return round(value, 2), hints
