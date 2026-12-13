# Crypto and Secrets: Randomness

Part of `index.md`. CWE-338 weak PRNG for security and 336 fixed seed.

## Sinks

| Sink kind | C/C++ | Java | Others |
|-----------|-------|------|--------|
| `crypto-call` random | `rand()`, `srand(time(NULL))` for tokens or keys | `java.util.Random`, `Math.random()`, `SecureRandom.setSeed(constant)` | Python `random.*`, JS `Math.random` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| CSPRNG | `SecureRandom` without a fixed seed, `/dev/urandom`, `getrandom`, `BCryptGenRandom`, Python `secrets`, `crypto.randomBytes` |

## Unsafe Shapes

1. **Weak random for security.** `rand()` or `java.util.Random` making a token, session
   id, password, salt or key. Patterns: `cross-function`.
2. **Fixed seed.** `SecureRandom.setSeed(42)`, `random.seed(0)` before security values.

## Safe Shapes

- goodB2G: the same value made by a CSPRNG.

## False Positive Traps

- `Random` in games, sampling, jitter or tests is not CWE-338. Check what the value protects.
