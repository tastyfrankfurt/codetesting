"""Parse a route registration around a map entry point. Text only, never runs target code.

Covers Express/Koa/Fastify style calls, Flask/FastAPI/Django, Spring/JAX-RS, ASP.NET,
Go net/http, gin, echo and chi, axum and actix. Anything else keeps method and path empty
and the model fills them in (rules/review.md).
"""
import re

METHODS = {"get", "post", "put", "delete", "patch", "all", "use", "head", "options"}
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE", "ALL"}
CALL_ROUTE = re.compile(
    r"\.(?P<method>get|post|put|delete|patch|all|use|head|options|GET|POST|PUT|DELETE|PATCH|"
    r"Get|Post|Put|Delete|Patch|HandleFunc|Handle|Map(?:Get|Post|Put|Delete|Patch))\(\s*"
    r"(?P<q>['\"`])(?P<path>[^'\"`]*)(?P=q)\s*(?:,(?P<rest>.*))?")
AXUM = re.compile(r"\.route\(\s*\"(?P<path>[^\"]*)\"\s*,\s*(?P<method>get|post|put|delete|patch)"
                  r"\((?P<rest>[\w:]+)\)")
DECORATOR = re.compile(
    r"^\s*(?:@[\w.]*?\.?(?P<m1>route|get|post|put|delete|patch|api_route|websocket)\("
    r"|@(?P<m2>Get|Post|Put|Delete|Patch|Request)Mapping\b\(?|@(?P<m3>GET|POST|PUT|DELETE|PATCH)\b"
    r"|\[Http(?P<m4>Get|Post|Put|Delete|Patch)\b\(?|#\[(?P<m5>get|post|put|delete|patch)\()"
    r"\s*(?:(?:value|path)\s*=\s*)?\{?\s*(?:r?['\"](?P<path>[^'\"]*)['\"])?(?P<rest>.*)")
JAXRS_PATH = re.compile(r"^\s*@Path\(\s*\"(?P<path>[^\"]*)\"")
DJANGO = re.compile(r"\b(?:re_)?path\(\s*r?['\"](?P<path>[^'\"]*)['\"]\s*,\s*(?P<rest>[\w.]+)")
METHODS_KW = re.compile(r"methods\s*=\s*\[([^\]]*)\]")
AUTH_RX = re.compile(
    r"(?i)auth|login|logged|session|jwt|token|passport|protect|guard|secure|require_?user|"
    r"verify|permission|ensure|Authorize|Secured|RolesAllowed|PreAuthorize")
ADMIN_RX = re.compile(r"(?i)admin|role|staff|superuser|PreAuthorize|RolesAllowed|Secured")
ANON_RX = re.compile(r"AllowAnonymous|permitAll|PermitAll|@public\b")
INLINE_AUTH = re.compile(
    r"(?i)(?:if\s*\(?\s*!?\s*(?:req\.)?(?:session\.\w*user\w*|user|current_user|"
    r"request\.user)\b.*(?:401|403|redirect|login|abort|Unauthori[sz]ed))|is_authenticated|"
    r"isAuthenticated\(\)|@login_required")
PARAM_RX = [
    (re.compile(r"\breq(?:uest)?\.(body|query|params|cookies|headers)\s*(?:\.\s*(\w+)|\[\s*['\"](\w+))"), None),
    (re.compile(r"\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*req(?:uest)?\.(body|query|params)"),
     "destructure"),
    (re.compile(r"\brequest\.(args|form|json|values|cookies|headers|GET|POST|query_params|data)"
                r"(?:\.get\(\s*|\[\s*)['\"](\w+)"), None),
    (re.compile(r"\.(?:getParameter|getHeader|FormValue|PostFormValue|Query|Param|DefaultQuery|"
                r"PostForm|QueryParam|FormValue)\(\s*\"(\w+)\""), "named"),
    (re.compile(r"@(RequestParam|PathVariable|RequestHeader|QueryParam|PathParam|FormParam)"
                r"(?:\(\s*(?:value\s*=\s*)?\"(\w+)\"\s*\))?\s+\w+(?:<[^>]*>)?\s+(\w+)"), "annotation"),
]
LOCATION = {"body": "body", "form": "body", "json": "body", "data": "body", "POST": "body",
            "query": "query", "args": "query", "GET": "query", "query_params": "query",
            "values": "query", "params": "path", "cookies": "cookie", "headers": "header",
            "RequestParam": "query", "PathVariable": "path", "RequestHeader": "header",
            "QueryParam": "query", "PathParam": "path", "FormParam": "body"}
PATH_PARAM = re.compile(r":(\w+)|<(?:\w+:)?(\w+)>|\{(\w+)(?::[^}]*)?\}")


def split_args(rest):
    """Top-level comma split of the text after the path, stopping at the closing paren."""
    out, depth, cur = [], 0, ""
    for char in rest or "":
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        if char == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += char
    if cur.strip():
        out.append(cur.strip())
    return [a for a in out if a]


def parse_route(lines, line, decorator_window=6):
    """Return {method, path, middleware, handler, inline, decorators} for the entry at `line`."""
    text = lines[line - 1] if 0 < line <= len(lines) else ""
    found = {"method": "", "path": "", "middleware": [], "handler": "", "inline": False,
             "decorators": []}
    match = CALL_ROUTE.search(text) or AXUM.search(text)
    if match:
        args = split_args(match.group("rest"))
        found["method"] = match.group("method").upper().replace("MAP", "")
        if found["method"] in ("HANDLEFUNC", "HANDLE"):
            found["method"] = "ANY"
        found["path"] = match.group("path")
        if args:
            last = args[-1]
            found["inline"] = bool(re.search(r"=>|\bfunction\b|\bfunc\s*\(|\blambda\b", last))
            found["handler"] = "" if found["inline"] else re.sub(r"[^\w.$:]", "", last)
            found["middleware"] = [re.sub(r"\s+", " ", a)[:60] for a in args[:-1]]
        return found
    match = DJANGO.search(text)
    if match:
        found.update(method="ANY", path=match.group("path"), handler=match.group("rest"))
        return found
    for num in range(max(1, line - decorator_window), line + 1):
        cur = lines[num - 1]
        found["decorators"] += [cur.strip()] if cur.strip().startswith(("@", "[", "#[")) else []
        dec = DECORATOR.search(cur)
        if dec:
            kind = next((dec.group(k) for k in ("m1", "m2", "m3", "m4", "m5") if dec.group(k)), "")
            verbs = METHODS_KW.search(dec.group("rest") or "")
            method = kind.upper()
            if method in ("ROUTE", "REQUEST", "API_ROUTE"):
                method = ",".join(re.findall(r"\w+", verbs.group(1))).upper() if verbs else "GET"
            found.update(method=method, path=dec.group("path") or found["path"])
        jax = JAXRS_PATH.search(cur)
        if jax:
            found["path"] = jax.group("path")
    return found


def auth_level(route, global_auth, handler_text):
    """Classify exposure as public, user, admin or unknown, with the evidence used."""
    marks = route["middleware"] + route["decorators"]
    if any(ANON_RX.search(m) for m in marks):
        return "public", "explicit anonymous marker"
    if any(ADMIN_RX.search(m) for m in marks):
        return "admin", ", ".join(m for m in marks if ADMIN_RX.search(m))[:80]
    hits = [m for m in marks if AUTH_RX.search(m)]
    if hits:
        return "user", ", ".join(hits)[:80]
    if global_auth:
        return "user", "global middleware " + global_auth
    if handler_text and INLINE_AUTH.search(handler_text):
        return "user", "check inside handler"
    return "public", "no auth marker found"


def params(route, handler_text):
    """Inputs the handler reads, as [{name, in}], deduplicated and in first-seen order."""
    seen, out = set(), []

    def add(name, where):
        if name and (name, where) not in seen:
            seen.add((name, where))
            out.append({"name": name, "in": where})
    for groups in PATH_PARAM.findall(route["path"]):
        add(next(g for g in groups if g), "path")
    for rx, mode in PARAM_RX:
        for m in rx.finditer(handler_text or ""):
            if mode == "destructure":
                for name in re.findall(r"(\w+)\s*(?:,|$|:)", m.group(1)):
                    add(name, LOCATION.get(m.group(2), "query"))
            elif mode == "named":
                add(m.group(1), "query")
            elif mode == "annotation":
                add(m.group(2) or m.group(3), LOCATION.get(m.group(1), "query"))
            else:
                add(next((g for g in m.groups()[1:] if g), ""), LOCATION.get(m.group(1), "query"))
    return out
