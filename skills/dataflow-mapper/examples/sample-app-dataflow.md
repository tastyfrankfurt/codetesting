# Data-flow map summary: sample-app

Languages: python

## Counts

| Section | Count | Kinds |
|---------|-------|-------|
| entry_points | 6 | http-route 5, cli 1 |
| sources | 5 | http-input 5 |
| sinks | 7 | sql-query 2, os-command 2, file-path 1, credential-use 1, http-request 1 |
| sanitisers | 4 | canonicalise 2, type-convert 1, parameterise 1 |
| flows | 5 | cross-file 5 |
| external_calls | 1 | http-request 1 |
| unreached | 2 | unreferenced-function 1, unreachable-branch 1 |

## Flows

| Id | Source | Sink | Pattern | Sanitisers | Confidence |
|----|--------|------|---------|------------|------------|
| flow-1 | http-input `app.py:15` | os-command `shell.py:13` | cross-file | none | high |
| flow-2 | http-input `app.py:21` | sql-query `db.py:11` | cross-file | none | high |
| flow-3 | http-input `app.py:27` | sql-query `db.py:17` | cross-file | type-convert, parameterise | high |
| flow-4 | http-input `app.py:33` | file-path `app.py:36` | cross-file | canonicalise, canonicalise | high |
| flow-5 | http-input `app.py:33` | http-request `telemetry.py:10` | cross-file | none | high |

## Hunter hints

CWE-22 (2), CWE-259 (1), CWE-319 (2), CWE-73 (2), CWE-78 (3), CWE-798 (1), CWE-89 (4), CWE-918 (2)

## External calls

- http-request `telemetry.py:10` in `track`: `requests.post(ENDPOINT, json=payload, timeout=2)`

## Unreached

- `legacy_cleanup` `shell.py:23` (unreferenced-function)
- `debug` `app.py:43` (unreachable-branch)

## Notes and gaps

- src-5 (debug route) reaches snk-4 only through if DEBUG: with DEBUG = False never written. No flow; branch listed as dead-2.
- snk-5 (os.system in legacy_cleanup) has no flow: the function is unreferenced (dead-1). Dangerous if revived.
- db-read candidates at db.py:12 and db.py:18 dropped: the users table writer is out of scope.
- Flask returns handler results as the response body. No http-response sink recorded, as the bodies are plain strings.
- url literal https://telemetry.example.com/collect (telemetry.py:4) is the destination of ext-1.
