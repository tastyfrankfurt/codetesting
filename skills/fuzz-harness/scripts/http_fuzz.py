#!/usr/bin/env python3
"""Run a completed fuzz plan against the app under test, in a sandbox, and record proof.

Opt-in only: a human approves the run at the Stage 04 checkpoint (rules/sandbox.md).
Refuses any base URL that is not loopback or a private host passed with --allow-host,
never follows redirects, ignores proxy settings and stops at the request budget.

Usage:
  python3 http_fuzz.py <fuzz-plan.json> --base-url http://127.0.0.1:4000
      [--allow-host NAME] [--only ep-3 ep-7] [--canary-bind 127.0.0.1 --canary-advertise HOST]
      -o <slug>-fuzz-results.json
"""
import argparse
import http.cookiejar
import json
import os
import re
import secrets
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import guard_lib as guard
import oracles

HERE = Path(__file__).resolve().parent
MAX_BODY = 200_000


class Runner:
    def __init__(self, plan, base_url, allow_hosts, canary):
        guard.check_destination(base_url, allow_hosts)
        lim = plan.get("limits", {})
        self.plan, self.base, self.canary = plan, base_url.rstrip("/"), canary
        self.budget = guard.Budget(lim.get("max_requests", 2000), lim.get("delay_s", 0.05))
        self.timeout, self.delay = lim.get("timeout_s", 10), lim.get("timing_delay_s", 3)
        self.open = guard.opener(http.cookiejar.CookieJar()).open
        self.payloads = json.loads((HERE / "payloads.json").read_text(encoding="utf-8"))

    def send(self, method, path, params, encoding, extra_headers=None):
        """One request. params: [(name, where, value)]. Returns status, headers, body, elapsed."""
        query, body = [], []
        for name, where, value in params:
            if where == "path":
                path = re.sub(r"(:%s\b|<(?:\w+:)?%s>|\{%s(?::[^}]*)?\})" % ((re.escape(name),) * 3),
                              urllib.parse.quote(str(value), safe=""), path)
            elif where == "body" and encoding != "query":
                body.append((name, value))
            else:
                query.append((name, value))
        url = self.base + path + ("?" + oracles.flatten(query) if query else "")
        data, headers = None, {"User-Agent": "sast-fuzz-harness"}
        if body and encoding == "json":
            data, headers["Content-Type"] = json.dumps(dict(body)).encode(), "application/json"
        elif body:
            data, headers["Content-Type"] = oracles.flatten(body).encode(), "application/x-www-form-urlencoded"
        headers.update(extra_headers or {})
        self.budget.spend()
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        start = time.monotonic()
        try:
            resp = self.open(req, timeout=self.timeout)
            status, hdrs, raw = resp.status, resp.headers, resp.read(MAX_BODY)
        except urllib.error.HTTPError as err:
            status, hdrs, raw = err.code, err.headers, err.read(MAX_BODY)
        except (socket.timeout, TimeoutError, urllib.error.URLError) as err:
            status, hdrs, raw = 0, {}, str(err).encode()
        return {"status": status, "headers": {k.lower(): v for k, v in dict(hdrs or {}).items()},
                "body": raw.decode("utf-8", "replace"), "elapsed": time.monotonic() - start,
                "request": {"method": method, "url": url, "body": data.decode() if data else ""}}

    def login(self):
        login = (self.plan.get("session") or {}).get("login")
        if not login:
            return None
        fields = [(k, "body", os.environ.get(v[1:], "") if str(v).startswith("$") else v)
                  for k, v in login.get("fields", {}).items()]
        resp = self.send(login.get("method", "POST"), login["path"], fields, login.get("encoding", "form"))
        return resp["status"]

    def render(self, payload, token):
        if "repeat" in payload:
            return payload["repeat"] * payload["n"] + payload.get("suffix", "")
        value = payload["value"]
        if isinstance(value, str):
            canary = self.canary.url if self.canary else "http://127.0.0.1:9"
            value = value.replace("{token}", token).replace("{canary}", canary)
            value = value.replace("{delay_ms}", str(self.delay * 1000)).replace("{delay}", str(self.delay))
        return value

    def fuzz_spec(self, spec):
        params = [(p["name"], p["in"], p["base"]) for p in spec["params"]]
        method, path, enc = spec["method"], spec["path"], spec.get("encoding", "form")
        base = self.send(method, path, params, enc)
        hits = []
        for idx, (name, where, _) in enumerate(params):
            for set_name in spec["payload_sets"]:
                for payload in self.payloads.get(set_name, []):
                    token = "fz" + secrets.token_hex(4)
                    value = self.render(payload, token)
                    sent = params[:idx] + [(name, where, value)] + params[idx + 1:]
                    resp = self.send(method, path, sent, enc)
                    fired = oracles.evaluate(payload["oracle"], payload, value, resp, base,
                                             self.canary, token, self.delay)
                    if fired:
                        hits.append({"param": name, "set": set_name, "oracles": fired,
                                     "payload": value if len(str(value)) < 300 else str(value)[:60] + "...",
                                     "request": resp["request"]})
        return {"entry_id": spec["entry_id"], "method": method, "path": path,
                "baseline": {"status": base["status"], "length": len(base["body"])}, "hits": hits,
                "hypotheses": [dict(h, verdict=oracles.verdict(h, hits)) for h in spec.get("hypotheses", [])]}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("plan")
    ap.add_argument("--base-url", required=True)
    ap.add_argument("--allow-host", action="append", default=[])
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--canary-bind", default="127.0.0.1")
    ap.add_argument("--canary-advertise")
    ap.add_argument("-o", "--out", required=True)
    args = ap.parse_args()
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    canary = guard.Canary(args.canary_bind, args.canary_advertise)
    try:
        run = Runner(plan, args.base_url, args.allow_host, canary)
        login_status = run.login()
        specs = [s for s in plan["specs"] if not args.only or s["entry_id"] in args.only]
        results = [run.fuzz_spec(s) for s in specs]
    finally:
        canary.close()
    out = {"target": plan.get("target", ""), "base_url": args.base_url, "login_status": login_status,
           "requests": run.budget.used, "specs": results}
    Path(args.out).write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    for res in results:
        verdicts = [h["verdict"] for h in res["hypotheses"]]
        print(f"{res['method']} {res['path']}: {len(res['hits'])} hits; hypotheses {verdicts}")
    print(f"{run.budget.used} requests -> {args.out}")


if __name__ == "__main__":
    main()
