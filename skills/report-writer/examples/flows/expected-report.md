# SAST report: sample-webapp

## Summary

2 findings reported.

| Severity | Count |
|----------|-------|
| critical | 0 |
| high | 1 |
| medium | 1 |
| low | 0 |
| info | 0 |

Top risks:

1. **OS command built from network input** (high, `src/cmd.c:40`)
2. **SQL query concatenated with a request parameter** (medium, `app/users.py:27`)

## Scope

Reviewed `src/` (C) and `app/` (Python) at commit `abc1234`. Excluded: `vendor/`, `tests/`.

## Findings

### [inj-001] OS command built from network input

| Field | Value |
|-------|-------|
| Severity | high |
| Confidence | high |
| Status | confirmed |
| CWE | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) |
| Location | `src/cmd.c:40` |
| Hunter | injection |

**Evidence:** system(buf) where buf comes from recv() at src/net.c:88 with no sanitiser

**Data-flow path (flow-3):**

   1. `src/net.c:88` (source): network-read: recv(sock, buf, len, 0)
   2. `src/main.c:31` (step)
   3. `src/cmd.c:40` (sink): os-command: system(buf)

**Why it matters:** recv() fills buf, which reaches system() unchanged

**Fix:** Call execv() with a fixed program path and pass the input as one argument, never through a shell.

Merged from: inj-001, inj-004

### [inj-002] SQL query concatenated with a request parameter

| Field | Value |
|-------|-------|
| Severity | medium |
| Confidence | medium |
| Status | likely |
| CWE | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| Location | `app/users.py:27` |
| Hunter | injection |

**Evidence:** query = "SELECT * FROM users WHERE name='" + name + "'"

**Data-flow path:**

   1. `app/routes.py:12` (source): request.args['name']
   2. `app/users.py:27` (sink): cursor.execute(query)

**Why it matters:** Assumes the route is reachable without login

**Fix:** Use a parameterised query: cursor.execute(sql, (name,)).

## Suspected malicious code

No malicious-code findings.

## Dead code

No dead-code findings.

## External call inventory

No external-calls findings.

## Needs human review

Nothing was marked for human review.
