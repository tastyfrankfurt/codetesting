# Crypto and Secrets

## Scope

Weak or misused cryptography and badly handled secrets: plaintext password storage
(CWE-256), hard-coded password (259), weak encoding of a password (261), cleartext
storage of sensitive data in a cookie (315), cleartext transmission (319), hard-coded
key (321), missing crypto step (325), broken or risky algorithm (327), weak hash (328),
predictable IV (329), predictable seed (336), weak PRNG for security (338), one-way hash
without salt (759) or with a predictable salt (760), RSA without OAEP (780), and
unprotected transport of credentials (523).

## Sources

Two directions:
- **Secret as source**: a literal password, key or IV in code or config, a value read
  from a properties file in plaintext, a password typed at the console. Track where the
  secret goes.
- **Untrusted data as source**: rarely matters here, except a key or algorithm name
  chosen by the attacker.
Juliet's good source for 259 and 321 reads the secret from a protected source instead
of a literal, for example a console read in the C cases.

## Sinks

| Sink kind | C/C++ | Java |
|-----------|-------|------|
| `credential-use` | `LogonUserA`, `CryptDeriveKey`, DB connect with password | `DriverManager.getConnection(url, user, pass)`, `PasswordAuthentication`, `KerberosKey` |
| `crypto-call` cipher | `CryptEncrypt` with `CALG_DES` or `CALG_RC4` | `Cipher.getInstance("DES")`, `"AES/ECB/..."`, `"RSA/NONE/NoPadding"` |
| `crypto-call` hash | `CALG_MD5`, `CALG_SHA1` for passwords | `MessageDigest.getInstance("MD5")`, SHA-1, digest with no or fixed salt |
| `crypto-call` random | `rand()`, `srand(time(NULL))` for tokens or keys | `java.util.Random`, `Math.random()`, `SecureRandom.setSeed(constant)` |
| storage | password written to file, registry or log as plaintext | `Properties.store`, `Cookie` value with a password |
| transmission | `send` of a password over a plain socket | plain `Socket` or `http://` URL carrying credentials |

## Sanitisers

| Kind | Required form |
|------|---------------|
| strong algorithm | AES-GCM or AES-CBC with HMAC, RSA-OAEP, SHA-256 or better for integrity, Argon2, bcrypt, scrypt or PBKDF2 for passwords |
| random IV and salt | Fresh per message or per password from a CSPRNG, stored alongside |
| CSPRNG | `SecureRandom` without a fixed seed, `/dev/urandom`, `getrandom`, `BCryptGenRandom` |
| external secret | Key or password from a vault, protected store or env injected at deploy, never a literal |
| TLS | Transport over TLS with certificate validation on |

## Unsafe Shapes

1. **Literal secret reaches an auth or crypto API.** `password = "ABCD1234!"` then
   `getConnection(url, "sa", password)`. Patterns: `direct`, `via-global`, `cross-file`.
2. **Broken cipher or mode.** DES, 3DES, RC2, RC4, Blowfish with small keys, ECB mode.
   Patterns: `direct`. Algorithm names may arrive `via-config`.
3. **Fast hash for passwords.** MD5, SHA-1 or a single SHA-256 of a password, with no or
   fixed salt. Patterns: `direct`, `cross-function`.
4. **Fixed IV or seed.** `new IvParameterSpec(new byte[16])`, `SecureRandom.setSeed(42)`.
5. **Weak random for security.** `rand()` or `java.util.Random` making a token, session
   id, password or key. Patterns: `cross-function`.
6. **Plaintext secret at rest or in transit.** Password in a properties file, cookie,
   log, or sent over a plain socket. Patterns: `via-storage`, `cross-file`.

## Safe Shapes

- goodG2B: the secret comes from a protected source (console prompt in Juliet, a vault
  or injected env in real code) into the same API.
- goodB2G: the sink uses a strong algorithm, a random salt or IV, OAEP padding, a
  CSPRNG, or encrypts before storing or sending.

## False Positive Traps

- MD5 or SHA-1 for non-security checksums, cache keys or ETags is not CWE-328.
- `Random` in games, sampling or tests is not CWE-338. Check what the value protects.
- Literals that look like passwords in tests, docs or example config are `info`.
  Check the file is shipped.
- Placeholder values (`changeme`, empty string, `${DB_PASS}`) are not hard-coded
  secrets, but an empty password accepted by the code may be a finding.
- A literal key used only to decrypt a bundled public asset can be acceptable. Say why.

## Juliet Cases Studied

CWE256_Plaintext_Storage_of_Password, CWE259_Hard_Coded_Password (C `w32_char`, Java
`Property`, `URLConnection`, `connect_tcp` paths into `getConnection` and
`PasswordAuthentication`), CWE261_Weak_Cryptography_for_Passwords, CWE315_Plaintext_
Storage_in_Cookie, CWE319_Cleartext_Tx_Sensitive_Info, CWE321_Hard_Coded_Cryptographic_
Key, CWE325_Missing_Required_Cryptographic_Step, CWE327_Use_Broken_Crypto, CWE328_
Reversible_One_Way_Hash, CWE329_Not_Using_Random_IV_with_CBC_Mode, CWE336_Same_Seed_in_
PRNG, CWE338_Weak_PRNG, CWE759 and CWE760 salt cases, CWE780_Use_of_RSA_Algorithm_
Without_OAEP, CWE523_Unprotected_Cred_Transport.
