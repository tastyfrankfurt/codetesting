# Authentication and Secrets: Tokens

Part of `index.md`. CWE-347 improper verification of a cryptographic signature, 345
insufficient verification of data authenticity, 294 authentication bypass by capture
and replay. Covers JWTs, signed cookies, webhook signatures and API keys.

## Sinks

The sink is where a token is decoded and its claims are trusted.

| Language | Decode and verify calls |
|----------|-------------------------|
| Java | `jjwt` `parser().verifyWith(key)`, `parse` versus `parseUnsecured`, `java-jwt` `JWT.decode` (no verify) versus `JWT.require(alg).build().verify` |
| C# | `JwtSecurityTokenHandler.ValidateToken` with `TokenValidationParameters` (`ValidateIssuerSigningKey`, `ValidateLifetime`, `ValidateAudience`), `ReadJwtToken` (no verify) |
| Python | `jwt.decode(t, key, algorithms=["HS256"])`, `options={"verify_signature": False}`, `jwt.get_unverified_claims`, `itsdangerous` loads |
| JS/TS | `jsonwebtoken` `jwt.verify` versus `jwt.decode`, `algorithms` option, `jose` `jwtVerify`, webhook `crypto.timingSafeEqual` |
| Go | `golang-jwt` `jwt.Parse` with a key func that checks `token.Method`, `ParseUnverified` |
| C/C++ | `libjwt` `jwt_decode` with a key, hand-rolled HMAC compares with `memcmp` |
| Rust | `jsonwebtoken::decode` with `Validation` (`validate_exp`, `set_audience`, `algorithms`), `dangerous_insecure_decode` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Verify before trust | Signature verified with a server-held key before any claim is read |
| Pinned algorithm | The accepted algorithm list is fixed by the server; `none` refused; RS/HS confusion prevented by key type |
| Claim checks | `exp`, `nbf`, `iss` and `aud` validated; short lifetimes; revocation or rotation for long-lived tokens |
| Replay defence | Nonces, timestamps with a small window, or one-time token ids for webhooks and magic links |
| Constant-time compare | HMAC and API key comparisons with `hmac.compare_digest`, `timingSafeEqual`, `subtle.ConstantTimeCompare` |

## Unsafe Shapes

1. **Decode without verify.** `jwt.decode(token)` or `verify_signature: False`, then
   `claims["role"]` used for access. Pattern: `direct`.
2. **Algorithm from the token.** `algorithms` not pinned, so `alg: none` or HS256 signed
   with the public RSA key passes.
3. **No expiry or audience check.** Tokens valid forever, or a token for one service
   accepted by another.
4. **Weak signing secret.** HMAC secret like `secret` or `changeme`, short or shared
   across environments (1391). Brute-forceable offline from any captured token.
5. **Replayable.** Webhook or callback signatures with no timestamp; magic-link and
   reset tokens reusable (294).
6. **Signature checked after use.** Claims or the body processed before the check.

## Safe Shapes

- goodG2B: the token is only displayed, never trusted for a decision.
- goodB2G: verification with a pinned algorithm, server key and claim checks runs
  before any claim is read.

## False Positive Traps

- `jwt.decode` without verify to read a `kid` header before choosing the key is fine if
  a full verify follows.
- Tokens verified by an API gateway before the service: say so, rate `medium` at most,
  and check the service is not reachable around the gateway.
