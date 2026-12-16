#!/usr/bin/env python3
"""Regression checks for discovery mode: planning, per-input payload sets, the quiet-route
cutoff, the time budget, and anomaly reporting. Uses its own 127.0.0.1 app, no target code.

Usage:
  python3 skills/fuzz-harness/scripts/test_discover.py
Exit 0 when every check passes.
"""
import json
import sys
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fuzz_plan  # noqa: E402
import guard_lib as guard  # noqa: E402
import http_fuzz  # noqa: E402
import report_lib  # noqa: E402
from test_fuzz import check, FAILS  # noqa: E402


class DiscoverApp(BaseHTTPRequestHandler):
    """/fetch reaches the canary (unknown SSRF); /quiet answers 200 to everything (no signal)."""

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
        if url.path == "/fetch":
            target = q.get("url", "")
            if target.startswith("http://127.0.0.1:"):
                try:
                    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(target, timeout=3).read()
                except OSError:
                    pass
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def row(eid, rank, path, params, sinks=()):
    return {"entry_id": eid, "rank": rank, "method": "GET", "path": path, "auth": "public",
            "sink_kinds": list(sinks), "sink_ids": [],
            "handler": {"file": "a.js", "line": 1, "end": 9},
            "params": [{"name": n, "in": "query"} for n in params]}


def plan_checks():
    spec = fuzz_plan.spec_for(row("e1", 1, "/p", ["redirectUrl", "comment"]), {}, [], discover=True)
    by = {p["name"]: p["sets"] for p in spec["params"]}
    check("discover spec is marked", spec["mode"] == "discover")
    check("url-like input gets redirect/ssrf classes", "redirect" in by["redirectUrl"]
          and "http-request" in by["redirectUrl"], by)
    check("text input gets output/template classes", "http-response" in by["comment"], by)
    check("generic is always last", by["comment"][-1] == "generic", by)
    check("unmatched input still gets generic", fuzz_plan.type_sets("xyz") == [])


def run_checks():
    server = ThreadingHTTPServer(("127.0.0.1", 0), DiscoverApp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    canary = guard.Canary()
    specs = [{"entry_id": "e1", "rank": 1, "method": "GET", "path": "/fetch", "encoding": "query",
              "mode": "discover", "payload_sets": ["generic"], "hypotheses": [],
              "params": [{"name": "url", "in": "query", "base": "/", "sets": ["http-request", "generic"]}]},
             {"entry_id": "e2", "rank": 2, "method": "GET", "path": "/quiet", "encoding": "query",
              "mode": "discover", "payload_sets": ["generic"], "hypotheses": [],
              "params": [{"name": "q", "in": "query", "base": "x", "sets": ["http-response", "generic"]}]}]
    plan = {"discover": True, "limits": {"max_requests": 500, "delay_s": 0, "timeout_s": 5,
            "timing_delay_s": 1, "quiet_cutoff": 4}}
    try:
        run = http_fuzz.Runner(plan, f"http://127.0.0.1:{server.server_address[1]}",
                               [], canary)
        state = {}
        for slow in (False, True):
            for item in specs:
                run.fuzz_spec(item, slow, state)
        out = report_lib.summarize(plan, run.base, None, run.budget, state, [report_lib.spec_result(s, state) for s in specs])
    finally:
        canary.close()
        server.shutdown()
    disc = {d["entry_id"]: d for d in out["discoveries"]}
    check("unexplained SSRF is reported as a discovery", disc.get("e1", {}).get("strength") == "strong", out["discoveries"])
    check("discovery names canary oracle", "canary" in disc.get("e1", {}).get("oracles", []))
    check("run is in discover mode", out["mode"] == "discover")
    e2 = next(s for s in out["specs"] if s["entry_id"] == "e2")
    check("quiet route is cut off early", len(e2["hits"]) == 0)
    check("quiet route sent at most the cutoff + a little", run.budget.used < 40, run.budget.used)


def budget_checks():
    b = guard.Budget(100, 0, time_budget_s=0.0001)
    import time
    time.sleep(0.01)
    try:
        b.spend()
        check("time budget stops the run", False)
    except guard.Refused:
        check("time budget stops the run", True)


def main():
    plan_checks()
    run_checks()
    budget_checks()
    print(f"\n{len(FAILS)} failed" if FAILS else "\nall checks passed")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
