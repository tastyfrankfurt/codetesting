"""Turn a run's raw hits into per-spec results, discoveries and a run summary.

A discovery is a hit that no known hypothesis explains: in verify mode a surprise, in
discover mode the whole point (rules/discovery.md). Kept out of http_fuzz.py for size.
"""
import oracles


def discoveries(spec, hits):
    """Hits a known hypothesis does not explain, each a lead for a possibly-unknown bug."""
    known = {h.get("kind") for h in spec.get("hypotheses", [])}
    out = []
    for h in hits:
        if h["set"] in known:
            continue  # already covered by a hypothesis verdict
        strong = [o["oracle"] for o in h["oracles"] if o["strength"] == "strong"]
        weak = [o["oracle"] for o in h["oracles"] if o["oracle"] in ("error", "timing", "status5xx")]
        if strong or weak:
            out.append({"param": h["param"], "set": h["set"], "oracles": strong or weak,
                        "strength": "strong" if strong else "weak",
                        "payload": h["payload"], "request": h["request"]})
    return out


def spec_result(spec, state):
    """Result record for one spec after both phases: hits, discoveries, hypothesis verdicts."""
    eid = spec["entry_id"]
    hits = state.get("hits", {}).get(eid, [])
    base = state.get("base", {}).get(eid, {"status": 0, "body": ""})
    down = eid in state.get("skipped", [])
    not_run = eid not in state.get("ran", set())
    cut = down or not_run
    reason = ("app unresponsive before this spec finished" if down else
              "not run: request or time budget spent" if not_run else "")
    return {"entry_id": eid, "method": spec["method"], "path": spec["path"],
            "mode": spec.get("mode", "verify"), "hits": hits,
            "baseline": {"status": base["status"], "length": len(base["body"])},
            "incomplete": reason, "discoveries": discoveries(spec, hits),
            "hypotheses": [dict(h, verdict=oracles.verdict(h, hits, cut))
                           for h in spec.get("hypotheses", [])]}


def summarize(plan, base_url, login_status, budget, state, results):
    """The output document, with every spec's discoveries pulled up into one list."""
    disc = [dict(d, entry_id=r["entry_id"], method=r["method"], path=r["path"])
            for r in results for d in r["discoveries"]]
    disc.sort(key=lambda d: (d["strength"] != "strong", d["entry_id"]))
    return {"target": plan.get("target", ""), "base_url": base_url, "login_status": login_status,
            "mode": "discover" if plan.get("discover") else "verify", "requests": budget.used,
            "time_budget_hit": bool(state.get("timeout")), "app_unresponsive": state.get("down"),
            "discoveries": disc, "specs": results}


def print_summary(out):
    """One line per spec, then the run totals, to stdout."""
    for res in out["specs"]:
        verdicts = [h["verdict"] for h in res["hypotheses"]]
        print(f"{res['method']} {res['path']}: {len(res['hits'])} hits; "
              f"{len(res['discoveries'])} discoveries; hypotheses {verdicts}")
    if out["app_unresponsive"]:
        print(f"APP STOPPED ANSWERING on {out['app_unresponsive']['entry_id']}; "
              "restart it before trusting any further run")
    if out["time_budget_hit"]:
        print("TIME BUDGET SPENT: routes after the last one above were not fuzzed")
    strong = sum(d["strength"] == "strong" for d in out["discoveries"])
    print(f"{out['requests']} requests; {len(out['discoveries'])} unexplained anomalies "
          f"({strong} strong) -> review as new candidates; written to the output file")
