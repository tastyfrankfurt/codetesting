"""Oracles for http_fuzz.py: did a payload make the app do something its baseline did not?

Each oracle compares one fuzzed response with the baseline response for the same route.
Strong oracles (marker, reflect, location, canary, header, timing) can confirm a
hypothesis. Weak ones (status5xx, error, diff) only say "look here" (rules/verdicts.md).
"""
import re
import urllib.parse

STRONG = {"marker", "reflect", "location", "canary", "header", "timing"}
ERROR_RX = re.compile(
    r"MongoError|MongoServerError|CastError|SQLSTATE|SQLException|syntax error at or near|"
    r"You have an error in your SQL syntax|ORA-\d{5}|sqlite3?\.|Traceback \(most recent call last\)|"
    r"SyntaxError|ReferenceError|TypeError: |at [\w.<>]+ \(/[^)]+:\d+:\d+\)|"
    r"java\.lang\.\w+Exception|System\.\w+Exception|panic: |Unhandled exception", re.I)
TIMING_SLACK = 0.8


def snippet(text, match, width=60):
    start = max(0, match.start() - width // 2)
    return text[start:match.end() + width // 2].replace("\n", " ")


def evaluate(oracles, payload, sent, resp, base, canary=None, token="", delay_s=3.0):
    """Return a list of {oracle, strength, evidence} for every oracle that fired."""
    fired = []
    body, base_body = resp["body"], base["body"]

    def add(name, evidence):
        fired.append({"oracle": name, "strength": "strong" if name in STRONG else "weak",
                      "evidence": evidence[:200]})
    for name in oracles:
        if name == "marker" and payload.get("marker"):
            rx = re.compile(payload["marker"], re.M)
            match = rx.search(body)
            if match and not rx.search(base_body) and match.group(0) not in sent:
                add(name, snippet(body, match))
        elif name == "reflect" and isinstance(sent, str) and "<fzx" in sent:
            tag = re.search(r"<fzx\w+>", sent).group(0)
            if tag in body:
                add(name, snippet(body, re.search(re.escape(tag), body)))
        elif name == "location":
            loc = resp["headers"].get("location", "")
            if loc and re.search(payload.get("marker", "fuzz\\.invalid"), loc):
                add(name, f"{resp['status']} Location: {loc}")
        elif name == "header":
            names = " ".join(resp["headers"])
            if re.search(payload.get("marker", "Fz-Injected"), names, re.I):
                add(name, "response header " + payload.get("marker", "Fz-Injected"))
        elif name == "canary" and canary and token and canary.saw(token):
            add(name, f"canary listener received {token}")
        elif name == "timing":
            if resp["elapsed"] >= base["elapsed"] + delay_s * TIMING_SLACK:
                hung = " (client timeout: real delay may be unbounded)" if resp["status"] == 0 else ""
                add(name, f"{resp['elapsed']:.2f}s against baseline {base['elapsed']:.2f}s{hung}")
        elif name == "status5xx" and resp["status"] >= 500 and base["status"] < 500:
            add(name, f"status {resp['status']} against baseline {base['status']}")
        elif name == "error":
            match = ERROR_RX.search(body)
            if match and not ERROR_RX.search(base_body):
                add(name, snippet(body, match))
        elif name == "diff":
            a, b = len(body), len(base_body)
            if resp["status"] != base["status"] or abs(a - b) > 0.3 * max(a, b, 1):
                add(name, f"status {base['status']}->{resp['status']}, length {b}->{a}")
    return fired


def flatten(pairs):
    """Form or query encoding; dict values use bracket keys (a[$gt]=) and lists repeat keys."""
    out = []
    for name, value in pairs:
        if isinstance(value, dict):
            out += [(f"{name}[{k}]", "" if v is None else str(v)) for k, v in value.items()]
        elif isinstance(value, list):
            out += [(name, str(v)) for v in value]
        else:
            out.append((name, str(value)))
    return urllib.parse.urlencode(out)


def verdict(hyp, hits, incomplete=False):
    """reproduced: a strong oracle fired for the hypothesis' sink kind. not-run: the app hung
    before this spec finished, so silence means nothing. See rules/verdicts.md."""
    same = [h for h in hits if hyp.get("kind") and h["set"] == hyp["kind"]]
    if any(o["strength"] == "strong" for h in same for o in h["oracles"]):
        return "reproduced"
    if same or (not hyp.get("kind") and hits):
        return "signal"
    return "not-run" if incomplete else "not-reproduced"


def render(payload, token, canary, delay):
    """Concrete payload value: repeats expanded, {token}, {canary}, {delay} filled."""
    if "repeat" in payload:
        return payload["repeat"] * payload["n"] + payload.get("suffix", "")
    value = payload["value"]
    if isinstance(value, str):
        value = value.replace("{token}", token).replace("{canary}", canary.url if canary else "http://127.0.0.1:9")
        value = value.replace("{delay_ms}", str(delay * 1000)).replace("{delay}", str(delay))
    return value


def spec_result(spec, state):
    """Result record for one spec after both phases."""
    eid, hits = spec["entry_id"], state.get("hits", {}).get(spec["entry_id"], [])
    base = state.get("base", {}).get(eid, {"status": 0, "body": ""})
    cut = eid in state.get("skipped", [])
    return {"entry_id": eid, "method": spec["method"], "path": spec["path"], "hits": hits,
            "baseline": {"status": base["status"], "length": len(base["body"])},
            "incomplete": "app unresponsive before this spec finished" if cut else "",
            "hypotheses": [dict(h, verdict=verdict(h, hits, cut)) for h in spec.get("hypotheses", [])]}
