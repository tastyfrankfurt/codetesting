# Crypto and Secrets: Algorithms

Part of `index.md`. CWE-327 broken algorithm, 328 weak hash, 325 missing step, 329
predictable IV, 759 and 760 missing or fixed salt, 780 RSA without OAEP, 916 password hash
with too little work (one fast round, low bcrypt cost), 208 secret compared with `==`
instead of a constant-time compare.

## Sinks

| Sink kind | C/C++ | Java | Others |
|-----------|-------|------|--------|
| `crypto-call` cipher | `CryptEncrypt` with `CALG_DES` or `CALG_RC4` | `Cipher.getInstance("DES")`, `"AES/ECB/..."`, `"RSA/NONE/NoPadding"` | Python `DES.new`, `MODE_ECB`; Node `createCipher` |
| `crypto-call` hash | `CALG_MD5`, `CALG_SHA1` for passwords | `MessageDigest.getInstance("MD5")`, SHA-1, digest with no or fixed salt | `hashlib.md5(password)` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| strong algorithm | AES-GCM or AES-CBC with HMAC, RSA-OAEP, SHA-256 or better for integrity, Argon2, bcrypt, scrypt or PBKDF2 for passwords |
| random IV and salt | Fresh per message or per password from a CSPRNG, stored alongside |

## Unsafe Shapes

1. **Broken cipher or mode.** DES, 3DES, RC2, RC4, Blowfish with small keys, ECB mode.
   Patterns: `direct`. Algorithm names may arrive `via-config`.
2. **Fast hash for passwords.** MD5, SHA-1 or a single SHA-256 of a password, with no or
   fixed salt. Patterns: `direct`, `cross-function`.
3. **Fixed IV.** `new IvParameterSpec(new byte[16])`.

## Safe Shapes

- goodB2G: the sink uses a strong algorithm, a random salt or IV, OAEP padding. There is
  no goodG2B for algorithm choice: a weak algorithm is weak whatever the input.

## False Positive Traps

- MD5 or SHA-1 for non-security checksums, cache keys or ETags is not CWE-328.
- Legacy decryption kept only to migrate old data is lower risk. Say so.
