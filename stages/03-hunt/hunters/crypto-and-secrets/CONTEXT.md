# Hunter: Crypto and Secrets

Weak protection of secrets: hard-coded passwords and keys (CWE-259, 321, 798), plaintext storage and transport (256, 261, 315, 319, 523), broken or risky crypto (327, 328, 780, 916, 208), sensitive data stored in clear (311, 312), weak randomness and seeds (336, 338), fixed IVs and salts (329, 759, 760) and missing steps (325). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> crypto-and-secrets -o /tmp/crypto-and-secrets-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/crypto-and-secrets/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **The pair is inverted for secrets.** A literal secret is the bad source. The good source is a protected one: prompt, vault, injected env var or secrets manager.
- **Shipped or not.** Confirm the file holding a literal secret ships with the product. Tests, docs and example config are `info`.
- **Placeholders.** `changeme`, empty strings and `${VAR}` templates are not hard-coded secrets, but code that accepts an empty password is.
- **Cipher and mode.** DES, 3DES, RC2, RC4, ECB, small RSA keys, PKCS#1 v1.5 for new code. Algorithm names may arrive from config.
- **Password hashing.** MD5, SHA-1 or a single fast hash for passwords is CWE-328 or 759. MD5 for an ETag or cache key is not.
- **Randomness.** `rand()`, `random`, `java.util.Random` or `Math.random` making tokens, ids, keys or salts is CWE-338.
- **Sensitive data at rest.** Follow every `sensitive-field` source (SSN, date of birth, card, bank, health) to where it is stored. A plain write with no field encryption, tokenisation or store-level encryption is CWE-312 (`storage.md`). An `encrypt` helper that exists but is not called on the write path counts as absent.
- **In transit.** A secret or personal data sent over `http://` or a plain socket is CWE-319. Where the call goes is the external-calls hunter's job; report the cleartext only.

## Pair check in this family

For hard-coded secrets, replacing the literal with a value from a protected source is the good twin. For weak algorithms the twin is the strong algorithm; there is no G2B, so skip pair step 1.

## Severity guide

| Case | Severity |
|------|----------|
| Hard-coded credential for a production service or a signing key | high, critical if it grants admin or remote access |
| Weak password hashing, predictable tokens | high |
| Broken cipher or fixed IV on real data | medium to high |
| Secret in a test or example file | info |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: key files in the tree by name (`*.pem`, `*.key`, `id_rsa`, `*.p12`, `*.jks`, `*.pfx`), assignments to names like `password`, `secret`, `key`, `token`, writes of `sensitive-field` values, and calls to hash, cipher and random APIs in the files the worklist touches.
3. Write `stages/03-hunt/output/crypto-and-secrets-candidates.json` with id prefix `cry`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Secret masked | Evidence never repeats a full secret value; show the first 4 characters and the length |
| Validator clean | `validate_candidates.py` reports no errors |
