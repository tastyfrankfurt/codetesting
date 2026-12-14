# Rule: Candidate File

The file every hunter writes to `stages/03-hunt/output/<hunter>-candidates.json`. It
wraps the candidate shape from `shared/finding-format.md`, so the report-writer and
triage can read it as a findings file, and adds two lists triage needs.

## Shape

```json
{
 "hunter": "injection",
 "target": "sample-app",
 "findings": [
  {"id": "inj-001", "hunter": "injection", "cwe": "CWE-78", "cwe_name": "OS Command Injection",
   "title": "Shell command built from the host query parameter",
   "file": "shell.py", "line": 13, "flow": "flow-1", "covers": ["flow-1"],
   "flow_path": [{"file": "app.py", "line": 15, "note": "request.args host"},
                 {"file": "shell.py", "line": 13, "note": "check_output(shell=True)"}],
   "evidence": "subprocess.check_output(cmd, shell=True) with cmd = 'ping -c 1 ' + host",
   "severity": "critical", "confidence": "high",
   "reasoning": "... Pair check: bad. G2B ruled out: ... B2G ruled out: ..."}
 ],
 "suppressed": [{"ref": "flow-3", "file": "db.py", "line": 17, "shape": "goodB2G", "reason": "..."}],
 "notes": ["anything outside this hunter's focus, for the hunter that owns it"]
}
```

## Field rules

| Field | Rule |
|-------|------|
| `id` | `<prefix>-NNN`, unique in the file. Prefixes below |
| `cwe` | `CWE-<n>`, most specific id that fits. May be empty only for dead-code, malicious-code and external-calls findings that fit no CWE (inventory items, unlisted destinations) |
| `cwe_name` | Short readable name. Optional but always fill it when `cwe` is set |
| `file`, `line` | The sink line, relative to the target root |
| `end_line` | Optional. Last line when the issue spans a block (a dead function, a payload) |
| `flow` | The map's flow id when one exists. Leave the key out when there is none, never `""` |
| `covers` | Optional. Map ids (flows or nodes) this finding accounts for, such as the lone node `snk-6` |
| `flow_path` | Optional. Copy the map's path with a `note` per hop, or write your own when the map missed the flow |
| `evidence` | The code at the sink and the decisive hop, quoted briefly |
| `severity`, `confidence` | Scales in `shared/finding-format.md`, confidence per `pair-verdict.md` |
| `reasoning` | Short chain of why it is reachable and unsafe. Family hunters end with the `Pair check:` line |

## Id prefixes

| Hunter | Prefix | Hunter | Prefix |
|--------|--------|--------|--------|
| injection | `inj` | crypto-and-secrets | `cry` |
| web-output | `web` | info-exposure | `inf` |
| path-and-files | `pth` | resource-and-errors | `res` |
| memory-buffers | `buf` | access-control | `acc` |
| memory-lifetime | `life` | deserialization | `des` |
| numeric | `num` | dead-code | `dead` |
| external-calls | `ext` | malicious-code | `mal` |
| concurrency | `conc` | auth-and-secrets | `auth` |
| sweep-chunk-NN | `swp-NN` | | |

Sweep findings also carry `family` (the owning hunter) and a `Sweep check:` line instead of
`Pair check:`; see `skills/code-sweep/rules/chunk-review.md`.

## Suppressed entries

`ref` is the map id the entry accounts for: a flow id (`flow-3`) or a node id (`snk-5`,
`dead-1`). `shape` is `goodG2B`, `goodB2G`, `good1` or `not-family` for family hunters,
and `live` or `legitimate` for dead-code, malicious-code and external-calls.

## One finding per root cause

- One sink reached by two sources is one finding. List the second source in `reasoning`
  and in `flow_path` notes. Triage merges across hunters, not within one.
- Two sinks fed by one source are two findings: each needs its own fix.
- Same pattern repeated in many files: report each location, up to 20, then one summary
  finding that lists the rest in `evidence`.

## Notes are for handoffs

Write a note, never a finding, when you see something another hunter owns. Start it
with the owning hunter's folder name (`injection:`, `dead-code:`, `external-calls:`), or
`mapper:` for a flow or node the map missed, for example `dead-code: shell.py:23
legacy_cleanup has no caller`. The orchestrator copies notes into the hunt summary.
Every worklist id must end up in a finding (`flow` or `covers`), a `suppressed` `ref`,
or a note that names it; the validator warns about any it cannot find.

## Check before you hand in

```
python3 skills/hunter-kit/scripts/validate_candidates.py stages/03-hunt/output/<hunter>-candidates.json \
    --map stages/02-dataflow/output/<slug>-dataflow.json --target targets/<project>
```

Fix every ERROR. A WARN needs a fix or a sentence in the finding's `reasoning`.
