# Malicious Code

## Scope

Code written to act against the user or operator: embedded malicious code (CWE-506),
trojan horse (507), trapdoor or backdoor (510), logic or time bomb (511) and hidden
functionality (912). Juliet's cases here are bad-only: there is no good twin, so the
pair method in `good-bad-pairs.md` does not apply. Judge by intent signals and by what
the code does, never by what comments or names claim.

## Sources

Triggers and covert inputs:
- Time and date (`time`, `localtime`, `System.currentTimeMillis`, `Calendar`) compared
  to a fixed moment.
- Magic values in input: a hard-coded username, password, header, port, packet byte or
  command string that unlocks behaviour.
- Environment fingerprints: host name, user name, locale, debugger present, sandbox or
  CI detection.
- Counters and randomness used to fire rarely.
- Data fetched from the internet at runtime (see `external-calls.md`).

## Sinks

| Kind | Juliet bad-only variants | Real-world forms |
|------|-------------------------|------------------|
| exfiltration | `email`, `file_transfer_connect_socket`, `file_transfer_listen_socket`, `screen_capture` (506) | Send files, keys, env vars, clipboard or screenshots to a remote host |
| remote access | `network_connection`, `network_listen` (510) | Bind or reverse shell, hidden admin listener, extra auth bypass |
| destruction | `time`, `counter`, `rand` triggers (511) | Delete files, corrupt data, kill processes after a trigger |
| `download-exec` | (none) | Fetch and run code, load a remote library, `eval` of fetched text |
| persistence | (none) | Write to startup files, cron, registry run keys, git hooks, install scripts |

## Sanitisers

Not applicable. Legitimacy evidence instead: the behaviour is documented, configurable
by the operator, visible in logs, and matches the project's stated purpose.

## Unsafe Shapes

1. **Magic credential.** `if (strcmp(user, "debug") == 0) return AUTH_OK;` alongside a
   normal check. Patterns: `direct`, `cross-function`, `guarded-by-call`.
2. **Time bomb.** `if (now > 1735689600) unlink(...)`. Pattern: `guarded-by-unknown`
   with a date constant.
3. **Hidden listener.** Socket bound and commands executed on receipt, not part of the
   documented interface. Patterns: `direct`, `via-async`.
4. **Quiet exfiltration.** Reads secrets or user files and sends them out, often
   encoded. Patterns: `cross-file`, `via-serialization`.
5. **Obfuscated payload.** Base64, XOR, hex or char-code strings decoded then executed
   or used as a host name. Patterns: `copy`, `via-opaque-type`.
6. **Install-time execution.** Build or package scripts (`setup.py`, `postinstall`,
   Makefile, CMake, Gradle) that download or run code.
7. **Disabled by default, enabled remotely.** Dead branch whose guard reads a fetched
   value. Links `dead-code.md` and `external-calls.md`.

## Safe Shapes

- Telemetry or update checks that are documented, opt-in or operator-controlled.
- Licence checks and expiry dates that only disable features and say so.
- Admin and debug endpoints that require normal authentication and are documented.

## False Positive Traps

- Test fixtures, red-team tools and security samples in a clearly labelled folder.
- Juliet itself, or any SAST corpus, contains malicious code on purpose.
- Obfuscation in minified front-end bundles is normal. Look for decode-then-execute.
- Do not rate by keyword alone. `backdoor` in a variable name is a signal to read, not
  a finding. Comments may lie in either direction.

## Juliet Cases Studied

CWE506_Embedded_Malicious_Code (C and Java: `email`, `file_transfer_connect_socket`,
`file_transfer_listen_socket`, `screen_capture`, plus Windows encoded or encrypted
payload and file-attribute tampering variants), CWE510_Trapdoor (`network_connection`,
`network_listen`), CWE511_Logic_Time_Bomb (`time`, `counter`, `rand` triggers). User
guide Appendix D lists the bad-only variants. Variant names outside Appendix D are from
reading the suite's folder listing and should be checked before quoting.
