# Finding Format

Hunters write candidate findings. Triage turns them into verified findings. Both use this shape.

## Candidate finding (Stage 03 output)

```json
{"id": "inj-001", "hunter": "injection", "cwe": "CWE-78", "title": "OS command built from network input",
 "file": "src/cmd.c", "line": 40, "flow": "flow-3",
 "evidence": "system(buf) where buf comes from recv() at src/net.c:88 with no sanitiser",
 "severity": "high", "confidence": "medium", "reasoning": "short chain of why this is reachable and unsafe"}
```

## Verified finding (Stage 04 output)

All candidate fields, plus:

```json
{"status": "confirmed", "merged_from": ["inj-001"], "fix": "one or two sentences", "verifier_notes": "..."}
```

`status` is `confirmed`, `likely`, `rejected` or `needs-human`. Rejected findings stay in the
triage file with a reason, so false-positive patterns can feed back into `knowledge/`.

## Optional report fields

Any finding may also carry these. Older findings without them stay valid.

| Field | Example | Used for |
|-------|---------|----------|
| `cwe_name` | `"OS Command Injection"` | Rule and taxon names in SARIF, readable CWE labels |
| `end_line` | `44` | SARIF `region.endLine` when the issue spans lines |
| `flow_path` | `[{"file": "a.py", "line": 3, "note": "request.args"}, ...]` | Inline source-to-sink path, used instead of looking up `flow` in the map |
| `fuzz_witness` | `{"entry_id": "ep-12", "param": "preTax", "payload": "13*7919", "oracle": "marker", "strength": "strong", "request": {...}}` | A sandbox fuzz hit that proves the finding (`skills/fuzz-harness/rules/verdicts.md`) |
| `trigger_conditions` | `[{"file": "auth.py", "line": 40, "condition": "search returns a row whose cn equals the input"}]` | Key conditions that must hold on the path from entry point to sink (Stage 04), and the witness for `confirmed` |

Use `""` or leave `cwe` out when no CWE fits (for example an external-call inventory entry).
A file of findings is either a JSON list or `{"target": "<target-slug>", "findings": [...]}`.
Stage 05 turns it into Markdown and SARIF 2.1.0 with `skills/report-writer/`.

## Severity scale

| Level | Meaning |
|-------|---------|
| critical | Remote, unauthenticated, leads to code execution or full data exposure |
| high | Exploitable with realistic preconditions, serious impact |
| medium | Exploitable with significant preconditions, or moderate impact |
| low | Hard to exploit, or minor impact |
| info | Not a vulnerability, but worth knowing (dead code, risky pattern) |

## Confidence scale

| Level | Meaning |
|-------|---------|
| high | Full source-to-sink path traced, no effective sanitiser |
| medium | Path traced with one assumption the hunter states in `reasoning` |
| low | Pattern match only, path not traced |
