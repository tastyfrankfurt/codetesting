# Information Exposure

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Sensitive data reaching a reader who should not see it: generic exposure (CWE-200,
359 personal data), error messages and stack traces (209, 210, 550), logs and debug
output (532, 533, 534, 535), environment and shell output (526), memory left holding
secrets (14, 226, 244, 591), secrets in query strings (598), and secrets or internal
details in shipped comments (615). Hard-coded secrets are owned by crypto-and-secrets;
this family reports where a secret is exposed to a reader, not that it exists.

## Sources

Here the sensitive value is the source and the reader is the sink. Sensitive sources:
passwords and password hashes, tokens and session ids, private keys, payment card and
bank data, government ids, health and personal data, internal hostnames, file paths,
SQL text, stack traces and library versions. The mapper tags personal and financial
fields as `sensitive-field` sources; start from those. `secrets.md` (referenced below) says what
counts as a secret. Juliet's bad source is usually a password read from the console or
a properties file; its good source is a non-sensitive literal.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `errors.md` | 209, 210, 550, 81 | http-response | Exception text, stack traces and debug pages sent to clients |
| `logs.md` | 532, 533, 534, 535, 526 | log-write | Secrets and personal data in logs, debug output and shell errors |
| `memory.md` | 14, 226, 244, 591 | free-or-release, allocation | Secrets left in memory, cleared buffers the compiler removes, swappable pages |
| `channels.md` | 200, 359, 538, 598, 615 | http-response, http-request | Query strings, responses carrying extra fields, comments, client bundles, files in public folders |
| `../crypto-and-secrets/secrets.md` | 256, 259, 798 | credential-use | What counts as a secret, and storage of secrets. Owned by crypto-and-secrets |
| `../injection/format-and-splitting.md` | 117 | log-write | Forged log lines. Owned by injection |

## Rules across sub-files

- Every finding names the reader: the anonymous client, any logged-in user, operators
  with log access, other processes on the host, or anyone with the shipped artifact.
- Rate by reader and value together. A token to an anonymous client is high; an internal
  path in an operator-only log is info.
- A secret that is hard-coded and also logged is two findings: crypto-and-secrets owns
  the literal, this family owns the log line. Cross-reference them.

## Juliet Cases Studied

CWE209_Information_Leak_Error (Java: exception `toString` or `printStackTrace` written to
the response), CWE226_Sensitive_Information_Uncleared_Before_Release and CWE244_Heap_
Inspection (C: password buffer freed or `realloc`ed without clearing), CWE14_Compiler_
Removal_Of_Code_To_Clear_Buffers (C: `memset` before `free` that optimisers drop),
CWE591_Sensitive_Data_Storage_in_Improperly_Locked_Memory (C: secret in pages that can
swap, good uses `VirtualLock` or `mlock`), CWE526_Info_Exposure_Environment_Variables,
CWE533_Info_Exposure_Server_Log, CWE534_Info_Exposure_Debug_Log, CWE535_Info_Exposure_
Shell_Error, CWE598_Information_Exposure_QueryString, CWE615_Info_Exposure_by_Comment
(Java). CWE-200, 359, 532 and 550 come from CWE guidance. Read as text for shape only.
