# Crypto and Secrets

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Weak or misused cryptography and badly handled secrets: plaintext password storage
(CWE-256), hard-coded password (259), weak encoding of a password (261), cleartext
storage of sensitive data in a cookie (315), cleartext transmission (319), hard-coded
key or credential (321, 798), missing crypto step (325), broken or risky algorithm (327),
weak hash (328), predictable IV (329), missing or cleartext storage of sensitive data
(311, 312), timing-unsafe comparison of secrets (208), weak password hashing effort (916), predictable seed (336), weak PRNG for security
(338), one-way hash without salt (759) or with a predictable salt (760), RSA without
OAEP (780), and unprotected transport of credentials (523).

## Sources

Two directions:
- **Secret as source**: a literal password, key or IV in code or config, a value read
  from a properties file in plaintext, a password typed at the console. Track where the
  secret goes. Here the literal is the bad source, inverting the usual pair.
- **Untrusted data as source**: rarely matters here, except a key or algorithm name
  chosen by the attacker.
- **Sensitive data as source**: `sensitive-field` nodes (SSN, card, bank, health) followed
  to where they are stored. See `storage.md`.
Juliet's good source for 259 and 321 reads the secret from a protected source instead
of a literal, for example a console read in the C cases.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `secrets.md` | 256, 259, 261, 315, 321, 522, 523, 798 | credential-use | Hard-coded and plaintext-stored secrets |
| `storage.md` | 311, 312 | sql-query, file-path | Personal and financial data stored in clear. Starts from `sensitive-field` sources |
| `algorithms.md` | 325, 327, 328, 329, 759, 760, 780, 916, 208 | crypto-call | Ciphers, modes, hashes, IVs, salts, padding |
| `randomness.md` | 330, 336, 338 | crypto-call | Weak PRNGs and fixed seeds for security values |
| `../external-calls/cleartext-and-tls.md` | 319, 295 | http-request, socket-connect | Secrets in transit. Owned by external-calls |

## Juliet Cases Studied

CWE256_Plaintext_Storage_of_Password, CWE259_Hard_Coded_Password (C `w32_char`, Java
`Property`, `URLConnection`, `connect_tcp` paths into `getConnection` and
`PasswordAuthentication`), CWE261_Weak_Cryptography_for_Passwords, CWE315_Plaintext_
Storage_in_Cookie, CWE319_Cleartext_Tx_Sensitive_Info, CWE321_Hard_Coded_Cryptographic_
Key, CWE325_Missing_Required_Cryptographic_Step, CWE327_Use_Broken_Crypto, CWE328_
Reversible_One_Way_Hash, CWE329_Not_Using_Random_IV_with_CBC_Mode, CWE336_Same_Seed_in_
PRNG, CWE338_Weak_PRNG, CWE759 and CWE760 salt cases, CWE780_Use_of_RSA_Algorithm_
Without_OAEP, CWE523_Unprotected_Cred_Transport. CWE-798 has no Juliet cases.
