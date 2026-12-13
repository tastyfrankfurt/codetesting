# Authentication and Secrets: Login and Credentials

Part of `index.md`. CWE-287 improper authentication, 288 bypass through an alternate
path, 290 bypass by spoofing, 307 no limit on failed attempts, 521 weak password
requirements, 1391 weak or default credentials, 204 response discrepancy (user
enumeration), 620 unverified password change, 640 weak password recovery, 308 single-factor
authentication where a second factor is required.

## Sinks

The sink is the decision that a caller is authenticated.

| Language | Credential checks to read |
|----------|---------------------------|
| Java | Spring Security `AuthenticationProvider`, `UserDetailsService`, `PasswordEncoder.matches`, custom filters that set `SecurityContextHolder` |
| C# | ASP.NET Identity `SignInManager.PasswordSignInAsync(..., lockoutOnFailure)`, `PasswordHasher`, custom `AuthenticationHandler` |
| Python | Django `authenticate`, `check_password`, Flask-Login `login_user`, hand-written `if user.password == form["password"]` |
| JS/TS | Passport strategies, `bcrypt.compare`, NextAuth `authorize`, hand-written comparisons in route handlers |
| Go | Hand-written handlers with `bcrypt.CompareHashAndPassword`, middleware reading identity headers |
| C/C++ | PAM conversation code, `crypt` and `strcmp`, `LogonUser` |
| Rust | `argon2::PasswordVerifier`, `bcrypt::verify`, axum extractors that build an `AuthUser` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Verified secret | Password checked against a slow salted hash with a constant-time compare; storage rules in `../crypto-and-secrets/algorithms.md` |
| Attempt limits | Per-account and per-IP throttling or lockout on every credential endpoint (login, token, reset, MFA) |
| Uniform failure | Same message, status and similar timing for unknown user and wrong password |
| Strong reset | Single-use, random (128 bits or more), short-lived reset tokens bound to the account, sent out of band |
| Re-verification | Old password or recent login before changing password, email or MFA |

## Unsafe Shapes

1. **Alternate path.** An API, legacy or debug endpoint that logs a user in without the
   checks the main form has (288). Pattern: `cross-file`.
2. **Trusting identity headers.** `X-User-Id`, `X-Forwarded-User` or a client
   certificate field accepted from any caller, not only from the trusted proxy (290).
3. **Fail-open check.** The verify call throws or returns an error and the handler logs
   the user in anyway. Hand off to resource-and-errors for the swallow.
4. **No throttling.** Unlimited attempts on login, OTP or reset-code endpoints (307).
5. **Default credentials.** `admin`/`admin` created on first run, or accepted when the
   configured password is empty (1391).
6. **Enumeration.** "No such user" versus "wrong password", or early return before the
   hash compare (204).
7. **Unverified change.** Juliet bad (620): password change without the old password.
   Weak recovery: security questions, predictable reset tokens, tokens that never expire
   or are not invalidated after use (640).
8. **Skippable second factor.** The session is marked logged in before the MFA step,
   so the next request skips it; or the API path has no MFA at all (308).

## Safe Shapes

- goodG2B: the endpoint is not an authentication decision.
- goodB2G: Juliet's 620 good asks for and checks the old password; real code verifies a
  salted slow hash in constant time behind throttling.

## False Positive Traps

- Throttling often lives in a gateway, WAF or framework plugin outside the repository.
  Say so and rate `medium` at most.
- Comparing hashes with `==` is a timing concern only when the attacker controls the
  hash input directly. Rate `low`.
- Password policy checks in the front end only are not policy; check the server.
