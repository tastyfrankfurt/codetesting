#!/usr/bin/env python3
"""Regression checks for the fuzz-harness skill. Starts its OWN tiny test app on 127.0.0.1
(defined below, no target code) and checks the guard, payloads, oracles and verdicts.

Usage:
  python3 skills/fuzz-harness/scripts/test_fuzz.py
Exit 0 when every check passes.
"""
import html
import json
import re
import sys
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import guard_lib as guard  # noqa: E402
import http_fuzz  # noqa: E402
import report_lib  # noqa: E402

FAILS = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (f": {detail}" if detail and not ok else ""))
    if not ok:
        FAILS.append(name)


class TestApp(BaseHTTPRequestHandler):
    """Deliberately weak endpoints that imitate each sink kind without running input."""

    def reply(self, status, body="", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
        if url.path == "/go":
            return self.reply(302, "", [("Location", q.get("next", "/"))])
        if url.path == "/fetch":
            target = q.get("url", "")
            if target.startswith("http://127.0.0.1:"):
                urllib.request.build_opener(urllib.request.ProxyHandler({})).open(target, timeout=3).read()
            return self.reply(200, "fetched")
        if url.path == "/echo":
            return self.reply(200, "<p>" + q.get("q", "") + "</p>")
        if url.path == "/safe":
            return self.reply(200, "<p>" + html.escape(q.get("q", "")) + "</p>")
        return self.reply(404)

    def do_POST(self):
        size = int(self.headers.get("Content-Length", 0))
        form = dict(urllib.parse.parse_qsl(self.rfile.read(size).decode()))
        expr = form.get("x", "")
        nums = re.fullmatch(r"(\d+)\*(\d+)", expr)
        words = re.fullmatch(r"'(\w+)'\+'(\w+)'", expr)
        if nums:
            return self.reply(200, "total " + str(int(nums.group(1)) * int(nums.group(2))))
        if words:
            return self.reply(200, "total " + words.group(1) + words.group(2))
        if re.fullmatch(r"\d*", expr):
            return self.reply(200, "total " + expr)
        return self.reply(500, "SyntaxError: Unexpected token")

    def log_message(self, *args):
        pass


def spec(eid, method, path, param, where, kind):
    return {"entry_id": eid, "method": method, "path": path, "encoding": "form",
            "params": [{"name": param, "in": where, "base": "1"}], "payload_sets": [kind, "generic"],
            "hypotheses": [{"sink": "snk-" + eid, "kind": kind, "file": "app", "line": 1, "candidates": []}]}


def refused(url, allow=()):
    try:
        guard.check_destination(url, allow)
        return False
    except guard.Refused:
        return True


def main():
    check("refuses public host name", refused("http://example.com/"))
    check("refuses public IP even when allowed", refused("http://8.8.8.8/", ["8.8.8.8"]))
    check("refuses private IP not allowed", refused("http://10.0.0.5/"))
    check("allows private IP when allowed", not refused("http://10.0.0.5:4000/", ["10.0.0.5"]))
    check("refuses non-http scheme", refused("file:///etc/passwd"))
    check("allows loopback", not refused("http://127.0.0.1:4000/"))
    budget = guard.Budget(1, 0)
    budget.spend()
    try:
        budget.spend()
        check("budget stops the run", False)
    except guard.Refused:
        check("budget stops the run", True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), TestApp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    canary = guard.Canary()
    plan = {"limits": {"max_requests": 400, "delay_s": 0, "timeout_s": 5, "timing_delay_s": 1},
            "specs": [spec("1", "POST", "/calc", "x", "body", "code-eval"),
                      spec("2", "GET", "/go", "next", "query", "redirect"),
                      spec("3", "GET", "/fetch", "url", "query", "http-request"),
                      spec("4", "GET", "/echo", "q", "query", "http-response"),
                      spec("5", "GET", "/safe", "q", "query", "http-response")]}
    try:
        run = http_fuzz.Runner(plan, f"http://127.0.0.1:{server.server_address[1]}", [], canary)
        state = {}
        for slow in (False, True):
            for item in plan["specs"]:
                run.fuzz_spec(item, slow, state)
        results = {s["entry_id"]: report_lib.spec_result(s, state) for s in plan["specs"]}
    finally:
        canary.close()
        server.shutdown()
    got = {k: r["hypotheses"][0]["verdict"] for k, r in results.items()}
    check("eval marker reproduces code-eval", got["1"] == "reproduced", got)
    check("Location header reproduces redirect, not followed", got["2"] == "reproduced", got)
    check("canary listener reproduces SSRF", got["3"] == "reproduced", got)
    check("raw reflection reproduces XSS", got["4"] == "reproduced", got)
    check("escaped output is not reproduced", got["5"] == "not-reproduced", got)
    weak = [o for h in results["1"]["hits"] for o in h["oracles"] if o["oracle"] == "status5xx"]
    check("syntax breaker gives a weak 5xx signal", bool(weak) and weak[0]["strength"] == "weak")
    hit = results["1"]["hits"][0]
    check("hit keeps a reproducer request", hit["request"]["method"] == "POST" and "x=" in hit["request"]["body"])
    check("object payload uses bracket keys", "a%5B%24gt%5D=" in http_fuzz.oracles.flatten([("a", {"$gt": ""})]))
    check("runner stayed in budget", run.budget.used <= 400)
    json.dumps(results)
    print(f"\n{len(FAILS)} failed" if FAILS else "\nall checks passed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
