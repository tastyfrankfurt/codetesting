# Malicious Code: Payloads, Exfiltration and Persistence

Part of `index.md`. CWE-506 embedded malicious code and 507 trojan horse.

## Sinks

| Kind | Juliet bad-only variants | Real-world forms |
|------|-------------------------|------------------|
| exfiltration | `email`, `file_transfer_connect_socket`, `file_transfer_listen_socket`, `screen_capture` | Send files, keys, env vars, clipboard or screenshots to a remote host |
| obfuscated execution | encoded or encrypted payload (Windows) | Base64, XOR, hex or char-code strings decoded then run |
| persistence | file-attribute tampering | Write to startup files, cron, registry run keys, git hooks, shell profiles |

## Sanitisers

Not applicable. Legitimacy evidence: documented, opt-in telemetry; crash reporters the
operator configures.

## Unsafe Shapes

1. **Quiet exfiltration.** Reads secrets or user files and sends them out, often
   encoded. Patterns: `cross-file`, `via-serialization`.
2. **Obfuscated payload.** Encoded strings decoded then executed or used as a host name.
   Patterns: `copy`, `via-opaque-type`.
3. **Install-time execution.** See `../external-calls/download-exec.md`.
4. **Persistence.** Code that adds itself to startup or hooks without the user asking.

## Safe Shapes

- Telemetry or update checks that are documented, opt-in or operator-controlled.

## False Positive Traps

- Obfuscation in minified front-end bundles is normal. Look for decode-then-execute.
- Base64 image data URIs and embedded fonts are not payloads.
