#!/usr/bin/env python3
"""Regression checks for slow payloads that hang the app (ReDoS on a single-threaded server)
and for numeric base values. Uses its own 127.0.0.1 test app, no target code.

Usage:
  python3 skills/fuzz-harness/scripts/test_fuzz_hang.py
Exit 0 when every check passes.
"""
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fuzz_plan  # noqa: E402
import http_fuzz  # noqa: E402
import report_lib  # noqa: E402
from test_fuzz import check, spec, FAILS  # noqa: E402

HUNG = threading.Event()


class SpinApp(BaseHTTPRequestHandler):
    """/echo reflects; a long /spin input ending in "!" (the ReDoS payload) pins the server until the test releases it."""

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True)).get("q", "")
        if url.path == "/spin" and len(q) > 1000 and q.endswith("!"):
            HUNG.set()
        while HUNG.is_set():
            time.sleep(0.05)
        self.send_response(200 if url.path in ("/echo", "/spin", "/") else 404)
        self.end_headers()
        self.wfile.write(("<p>" + q + "</p>").encode())

    def log_message(self, *args):
        pass


def hang_checks():
    """A slow payload that hangs the app must not turn later specs into false negatives."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), SpinApp)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    plan = {"limits": {"max_requests": 200, "delay_s": 0, "timeout_s": 2, "timing_delay_s": 1},
            "specs": [spec("6", "GET", "/spin", "q", "query", "regex-test"),
                      spec("7", "GET", "/echo", "q", "query", "http-response"),
                      spec("8", "GET", "/spin", "q", "query", "regex-test")]}
    run = http_fuzz.Runner(plan, f"http://127.0.0.1:{server.server_address[1]}", [], None)
    state = {}
    for slow in (False, True):
        for item in plan["specs"]:
            run.fuzz_spec(item, slow, state)
    got = {s["entry_id"]: report_lib.spec_result(s, state) for s in plan["specs"]}
    HUNG.clear()
    server.shutdown()
    verdicts = {k: r["hypotheses"][0]["verdict"] for k, r in got.items()}
    check("hang is detected and recorded", (state.get("down") or {}).get("entry_id") == "6", state.get("down"))
    check("ReDoS that hangs the app is reproduced", verdicts["6"] == "reproduced", verdicts)
    check("fast payloads ran before the hang", verdicts["7"] == "reproduced", verdicts)
    check("spec cut short by the hang is not-run, not clean", verdicts["8"] == "not-run" and got["8"]["incomplete"], verdicts)
    row = {"entry_id": "e", "rank": 1, "method": "POST", "path": "/c", "auth": "public", "sink_ids": [],
           "sink_kinds": ["code-eval"], "handler": {"file": "a.js", "line": 1, "end": 9},
           "params": [{"name": "preTax", "in": "body"}, {"name": "roth", "in": "body"}]}
    bases = [p["base"] for p in fuzz_plan.spec_for(row, {}, [])["params"]]
    check("numeric siblings keep unknown fields numeric", bases == ["1", "1"], bases)


if __name__ == "__main__":
    hang_checks()
    print(f"\n{len(FAILS)} failed" if FAILS else "\nall checks passed")
    sys.exit(1 if FAILS else 0)
