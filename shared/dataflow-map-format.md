# Data-flow Map Format

The data-flow map is the single shared artifact every hunter reads. Stage 02 writes it as
`stages/02-dataflow/output/<target-slug>-dataflow.json`, plus a short markdown summary.

## Top-level shape

```json
{
  "target": "<target-slug>",
  "languages": ["c", "java"],
  "entry_points": [ENTRY],
  "sources": [NODE],
  "sinks": [NODE],
  "sanitisers": [NODE],
  "flows": [FLOW],
  "external_calls": [NODE],
  "unreached": [NODE],
  "notes": ["anything the mapper was unsure about"]
}
```

## NODE

```json
{"id": "src-12", "kind": "network-read", "file": "src/net.c", "line": 88,
 "function": "read_request", "expr": "recv(sock, buf, len, 0)", "cwe_hints": ["CWE-78", "CWE-121"]}
```

- `kind` comes from the vocabulary in `knowledge/` (for example `network-read`, `file-read`,
  `env-read`, `os-command`, `sql-query`, `memory-copy`, `http-request`).
- `cwe_hints` lets Stage 03 pick which hunters to run. It is a hint, not a finding.

## FLOW

```json
{"id": "flow-3", "source": "src-12", "sink": "snk-4", "sanitisers": [],
 "path": [{"file": "src/net.c", "line": 88}, {"file": "src/cmd.c", "line": 40}],
 "pattern": "cross-function", "confidence": "medium"}
```

- `pattern` names the control or data-flow shape, using the flow-pattern vocabulary in
  `knowledge/juliet/` once it exists (for example `direct`, `cross-function`, `cross-file`,
  `via-container`, `via-global`, `guarded-by-constant`).
- `confidence` is `high`, `medium` or `low`, and reflects how sure the mapper is that the path is real.

## ENTRY

```json
{"id": "ep-1", "file": "src/main.c", "line": 10, "function": "main", "kind": "cli"}
```

## Rules

- Every node has a file and line. No line, no node.
- Keep ids stable within a run so hunters and triage can cite them.
- Unreached functions and branches go in `unreached`. The dead-code hunter starts there.
