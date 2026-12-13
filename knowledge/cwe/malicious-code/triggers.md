# Malicious Code: Triggers

Part of `index.md`. CWE-511 logic and time bombs, plus environment-probing evasion.

## Sinks

| Kind | Juliet bad-only variants | Real-world forms |
|------|-------------------------|------------------|
| destruction | `time`, `counter`, `rand` triggers | Delete files, corrupt data, kill processes after a trigger |
| evasion | (none) | Behave differently under a debugger, sandbox or CI |

## Sanitisers

Not applicable. Legitimacy evidence: licence checks and expiry dates that only disable
features and say so; documented scheduled jobs.

## Unsafe Shapes

1. **Time bomb.** `if (now > 1735689600) unlink(...)`. Pattern: `guarded-by-unknown`
   with a date constant.
2. **Rare trigger.** A counter or random draw gating destructive or covert behaviour.
3. **Evasion.** A debugger or sandbox check that switches off logging or switches on a
   payload.

## Safe Shapes

- Expiry checks that disable features with a message; retries with random jitter.

## False Positive Traps

- Certificate and token expiry checks compare the clock to a date on purpose.
- Anti-debugging in licensed software is unwelcome but not malicious by itself. Report
  what the branch does, not the probe.
