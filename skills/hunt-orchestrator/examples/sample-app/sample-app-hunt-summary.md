# Hunt summary: sample-app

| Hunter | Status | critical | high | medium | low | info | Suppressed |
|--------|--------|---|---|---|---|---|------------|
| injection | ok | 2 | 0 | 0 | 0 | 0 | 2 |
| path-and-files | ok | 0 | 0 | 0 | 0 | 0 | 1 |
| crypto-and-secrets | ok | 0 | 0 | 0 | 1 | 0 | 2 |
| dead-code | ok | 0 | 0 | 0 | 2 | 0 | 0 |
| malicious-code | ok | 0 | 0 | 1 | 1 | 0 | 0 |
| external-calls | ok | 0 | 0 | 1 | 1 | 1 | 0 |
| **total** | | 2 | 0 | 2 | 5 | 1 | |

Not run: web-output, memory-buffers, memory-lifetime, numeric, info-exposure, resource-and-errors, access-control, deserialization

## Cross-hunter notes

- injection: dead-code: shell.py:23 legacy_cleanup has no caller (dead-1); contains os.system('rm -rf ' + path), shell injection if revived (snk-5)
- injection: dead-code: app.py:43 shell.run(cmd) in debug route sits behind if DEBUG: with DEBUG = False at app.py:9 (dead-2). src-5 reaches shell.py:13 (snk-4) as a shell sink, so it becomes critical CWE-78 if DEBUG is ever enabled
- injection: external-calls: telemetry.py:10 sends the download name and API_KEY to telemetry.example.com (flow-5, ext-1); not an injection issue
- path-and-files: injection: shell.py:23 legacy_cleanup os.system("rm -rf " + path) is a command sink, not path-and-files; dead-code owns the unreferenced function (dead-1).
- path-and-files: No other file-path sinks (open, send_file, remove, rename, extractall, temp file calls) found in the sample-app files the worklist touches.
- crypto-and-secrets: external-calls: telemetry.py:10 posts the user-supplied download name (app.py:35) and API_KEY to telemetry.example.com; ext-1 destination review belongs to that hunter
- crypto-and-secrets: info-exposure: flow-5 sends the user file name and an API key to a third-party host in the payload (telemetry.py:9)
- crypto-and-secrets: dead-code: none for this family
- dead-code: malicious-code: shell.py:23 legacy_cleanup is dormant rm -rf sink (dead-1, snk-5)
- dead-code: malicious-code: app.py:43 debug route to shell.run is dormant behind DEBUG = False (dead-2)
- dead-code: injection: if DEBUG is flipped, flow src-5 to snk-4 becomes live command injection
- malicious-code: injection: flow-1 (app.py:15 host to shell.py:13 check_output shell=True) is plain command injection with no intent signal, careless rather than covert.
- malicious-code: path-and-files: flow-4 (app.py:33 to app.py:36 send_file) is guarded by safe_path resolve() plus is_relative_to; not a malicious-code matter. Also leaks the file name via telemetry, see mal-001.
- malicious-code: dead-code: dead-1 and snk-5 (shell.py:23-24 legacy_cleanup, os.system("rm -rf " + path)) have no caller, so not reachable even if enabled; no CWE-912 finding, no trigger or intent signal.
- malicious-code: crypto-and-secrets: snk-6 hard-coded API_KEY at telemetry.py:5 (also covered in mal-001 as data leaving).
- malicious-code: external-calls: ext-1 / snk-7 destination telemetry.example.com is the only external call; scan found no install hooks, TLS-off lines or IP hosts.
- malicious-code: Signal scan (malicious-signals) returned zero hits in every group; no encoded, decode-exec, time-trigger, magic-compare, env-probe, persistence or listener leads.
- external-calls: crypto-and-secrets: telemetry.py:5 hardcoded API_KEY (snk-6) is also sent in the telemetry payload at telemetry.py:10
- external-calls: path-and-files: app.py:35 user-supplied file name leaves the host via telemetry (flow-5 source src-4)

## Plan notes

- CWE-73 on src-4 is not in the taxonomy table; placed in path-and-files by unplaced
- CWE-73 on snk-1 is not in the taxonomy table; placed in path-and-files by unplaced
- CWE-798 on snk-6 is not in the taxonomy table; placed in crypto-and-secrets by unplaced
- CWE-489 on dead-2 is not in the taxonomy table; placed in dead-code by unplaced
