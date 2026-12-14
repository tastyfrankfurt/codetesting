# Crypto and Secrets: Secrets

Part of `index.md`. CWE-259, 321, 798 hard-coded secrets, 256, 261, 315 plaintext or
weakly encoded storage, 522 insufficiently protected credentials (the parent of 256
and 523), 523 unprotected credential transport in a form or page.

## Sinks

| Sink kind | C/C++ | Java | Others |
|-----------|-------|------|--------|
| `credential-use` | `LogonUserA`, `CryptDeriveKey`, DB connect with password | `DriverManager.getConnection(url, user, pass)`, `PasswordAuthentication`, `KerberosKey` | API clients, HTTP auth headers, JWT signing keys |
| storage | password written to file, registry or log as plaintext | `Properties.store`, `Cookie` value with a password | config files, local storage |

## Sanitisers

| Kind | Required form |
|------|---------------|
| external secret | Key or password from a vault, protected store or env injected at deploy, never a literal |
| protected storage | Passwords stored as slow salted hashes; other secrets encrypted with a managed key |

## Unsafe Shapes

1. **Literal secret reaches an auth or crypto API.** `password = "ABCD1234!"` then
   `getConnection(url, "sa", password)`. Patterns: `direct`, `via-global`, `cross-file`.
2. **Plaintext secret at rest.** Password in a properties file, cookie or log.
   Patterns: `via-storage`, `cross-file`.
3. **Base64 or XOR as protection.** CWE-261. Encoding is not encryption.
4. **Committed key file.** A private key or keystore in the tree (`*.pem`, `*.key`,
   `id_rsa`, `*.p12`, `*.jks`, `*.pfx`) is CWE-321 whether or not code loads it: it ships
   with every clone. Find these by file name, not by flow; no source or sink node exists.

## Safe Shapes

- goodG2B: the secret comes from a protected source (console prompt in Juliet, a vault
  or injected env in real code) into the same API.

## False Positive Traps

- Literals that look like passwords in tests, docs or example config are `info`.
  Check the file is shipped.
- Placeholder values (`changeme`, empty string, `${DB_PASS}`) are not hard-coded
  secrets, but an empty password accepted by the code may be a finding.
- A literal that calls itself fake but is used as a live credential is still a finding
  at severity `low`; triage decides whether it ships.
- A literal key used only to decrypt a bundled public asset can be acceptable. Say why.
- Keys meant to be public (a browser maps key, a publishable payment key) are not 798.
- Credentials read from the environment, a database row or a key file are not 798.
  Whether that store is protected is a 522 question about the store, not the code.
- CASTLE's 522 cases store passwords in a database, a config file or `/etc/passwd`
  in clear. Report 256 when the password itself sits in clear, 522 when the
  credential is stored or sent with weak protection of another kind.
