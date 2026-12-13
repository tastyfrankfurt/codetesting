# Malicious Code

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Code written to act against the user or operator: embedded malicious code (CWE-506),
trojan horse (507), trapdoor or backdoor (510), logic or time bomb (511) and hidden
functionality (912). Juliet's cases here are bad-only: there is no good twin, so the
pair method in `knowledge/juliet/good-bad-pairs.md` does not apply. Judge by intent
signals and by what the code does, never by what comments or names claim.

## Sources

Triggers and covert inputs:
- Time and date (`time`, `localtime`, `System.currentTimeMillis`, `Calendar`) compared
  to a fixed moment.
- Magic values in input: a hard-coded username, password, header, port, packet byte or
  command string that unlocks behaviour.
- Environment fingerprints: host name, user name, locale, debugger present, sandbox or
  CI detection.
- Counters and randomness used to fire rarely.
- Data fetched from the internet at runtime.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `backdoors.md` | 510 | credential-use, socket-connect | Magic credentials, hidden listeners, auth bypasses |
| `triggers.md` | 511 | none | Time, counter, random and environment triggers |
| `payloads.md` | 506, 507 | code-eval, http-request | Obfuscated payloads, exfiltration, persistence |
| `../external-calls/download-exec.md` | 494, 829 | download-exec | Fetch then run, install hooks. Owned by external-calls |
| `../dead-code/unreachable.md` | 912, 561, 489 | none | Dormant dangerous code one change from running. Owned by dead-code |

## Rules across sub-files

- Legitimacy evidence replaces sanitisers: the behaviour is documented, opt-in or
  operator-configurable, visible in logs, and matches the project's stated purpose.
- Self-description alone (a module named `telemetry`) is weak evidence. Without
  documentation, opt-in or configuration, report at `low` and let triage decide.
- Test fixtures, red-team tools, security samples and SAST corpora such as Juliet
  contain malicious code on purpose. Say so and move on.

## Juliet Cases Studied

CWE506_Embedded_Malicious_Code (C and Java: `email`, `file_transfer_connect_socket`,
`file_transfer_listen_socket`, `screen_capture`, plus Windows encoded or encrypted
payload and file-attribute tampering variants), CWE510_Trapdoor (`network_connection`,
`network_listen`), CWE511_Logic_Time_Bomb (`time`, `counter`, `rand` triggers). User
guide Appendix D lists the bad-only variants. Variant names outside Appendix D are from
reading the suite's folder listing and should be checked before quoting.
