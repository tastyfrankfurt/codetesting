# Data-flow map summary: relay-app

Languages: c-cpp, csharp, go, java, javascript, python, rust

## Counts

| Section | Count | Kinds |
|---------|-------|-------|
| entry_points | 23 | http-route 14, library-export 8, cli 1 |
| sources | 12 | http-input 12 |
| sinks | 28 | lock-or-thread 14, credential-use 13, free-or-release 1 |
| sanitisers | 0 |  |
| flows | 8 | direct 8 |
| external_calls | 0 |  |
| unreached | 0 |  |

## Flows

| Id | Source | Sink | Pattern | Sanitisers | Confidence |
|----|--------|------|---------|------------|------------|
| flow-1 | http-input `TokenGate.cs:19` | credential-use `TokenGate.cs:21` | direct | none | high |
| flow-2 | http-input `TokenGate.cs:29` | credential-use `TokenGate.cs:42` | direct | none | high |
| flow-3 | http-input `gateway.py:35` | credential-use `gateway.py:35` | direct | none | high |
| flow-4 | http-input `gateway.py:47` | credential-use `gateway.py:47` | direct | none | high |
| flow-5 | http-input `quota.go:43` | credential-use `quota.go:44` | direct | none | high |
| flow-6 | http-input `quota.go:53` | credential-use `quota.go:54` | direct | none | high |
| flow-7 | http-input `session.js:29` | credential-use `session.js:29` | direct | none | high |
| flow-8 | http-input `session.js:34` | credential-use `session.js:34` | direct | none | high |

## Hunter hints

CWE-1391 (1), CWE-287 (4), CWE-307 (4), CWE-347 (14), CWE-362 (2), CWE-364 (3), CWE-366 (7), CWE-384 (2), CWE-415 (1), CWE-416 (1), CWE-479 (2), CWE-543 (1), CWE-572 (2), CWE-609 (1), CWE-798 (1)

## External calls

None found.

## Unreached

None.

## Notes and gaps

- Structural cases with no sink kind (read by the concurrency and auth-and-secrets hunters): quota.go counts[user] read at line 22 and incremented at line 26 from net/http handlers, which run concurrently; src-7 and src-8 are the client keys. gateway.py src-3 and src-4 are an X-User-Id identity header decided on at lines 17 and 27.
- worker.c on_hup (lines 15 to 19) runs printf and free(g_buf) in a signal handler while main writes g_buf at line 55; snk-23 is the free.
- Registry.java and ledger.rs are libraries: their public functions are library-export entry points, so nothing is unreached. Seed dead-1 to dead-9 dropped for that reason.
- Dropped seed sinks: constant-format printf (worker.c:16), constant malloc and strcpy (worker.c:46, 55), pthread_join lines, new Thread constructors (the run and start lines carry the case), constant http-response bodies, claim echoes after the decode sinks, and the TokenValidationParameters construction (part of the flow-2 verify).
