# Malicious Code: Backdoors

Part of `index.md`. CWE-510 trapdoor and hidden remote access.

## Sinks

| Kind | Juliet bad-only variants | Real-world forms |
|------|-------------------------|------------------|
| remote access | `network_connection`, `network_listen` | Bind or reverse shell, hidden admin listener |
| auth bypass | (none) | Extra credential check that grants access beside the normal one |

## Sanitisers

Not applicable. Legitimacy evidence: documented admin interfaces behind normal
authentication, operator-configured break-glass accounts.

## Unsafe Shapes

1. **Magic credential.** `if (strcmp(user, "debug") == 0) return AUTH_OK;` alongside a
   normal check. Patterns: `direct`, `cross-function`, `guarded-by-call`.
2. **Hidden listener.** Socket bound and commands executed on receipt, not part of the
   documented interface. Patterns: `direct`, `via-async`.

## Safe Shapes

- Admin and debug endpoints that require normal authentication and are documented.

## False Positive Traps

- Test credentials in test code that never ships.
- `backdoor` in a variable name is a signal to read, not a finding.
