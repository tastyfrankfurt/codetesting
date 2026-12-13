# Crypto and Secrets: Sensitive Data at Rest

Part of `index.md`. CWE-311 missing encryption of sensitive data and 312 cleartext
storage of sensitive information: personal, financial or health data written to a
database, file, cache or cookie as plain text. Passwords are `secrets.md` (256), not here.
Added after the NodeGoat blind run, where SSN and date of birth were stored in clear and
no hunter owned the check (`evaluation/nodegoat/score.md`).

## Sources

`sensitive-field` nodes in the map: values named like `ssn`, `dob`, card number, bank
account or routing number, passport, tax id, medical record. The seeder tags them by name
(`skills/dataflow-mapper/scripts/signatures/sensitive-fields.json`). Add fields the name
list misses when the code or schema makes the meaning plain (`nationalNumber`, `nhs_no`).

## Sinks

| Language | Where sensitive data comes to rest |
|----------|------------------------------------|
| JS/TS | MongoDB `insert*`, `update*` with `$set: user`, Mongoose `save()`, Sequelize `create`, `localStorage.setItem`, `res.cookie` |
| Python | Django or SQLAlchemy model `save()`, `session.add`, pymongo `insert_one`, `open(...).write`, `pickle.dump` |
| Java | JPA `persist`, `save`, JDBC `INSERT` parameters, `Files.write`, `Properties.store` |
| C# | EF `Add` plus `SaveChanges`, Dapper `Execute("INSERT ...")`, `File.WriteAllText` |
| Go | `db.Exec("INSERT ...", v)`, GORM `Create`, `os.WriteFile` |
| Rust | `sqlx::query("INSERT ...").bind(v)`, diesel `insert_into`, `fs::write` |
| C/C++ | `fwrite`, `sqlite3_bind_text` into a plain column |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Field encryption | Encrypt before the write with an authenticated cipher (AES-GCM, ChaCha20-Poly1305) and a managed key, then decrypt on read |
| Store-level encryption | Column encryption (Always Encrypted, pgcrypto, MongoDB CSFLE or Queryable Encryption) configured in the repo |
| Tokenisation | Only a token or the last four digits are stored; the full value lives in a vault |
| Not stored | The value is checked and dropped, never persisted |

## Unsafe Shapes

1. **Request field to plain column.** `user.ssn = req.body.ssn` then `update({$set: user})`.
   Pattern: `direct` or `cross-file` (handler and DAO in different files).
2. **Encryption code present but unused.** An `encrypt` helper defined and never called on
   the write path, or called on some fields only. Check every sensitive field.
3. **Weak protection.** Base64, XOR, a hash of a low-entropy value (a 9-digit SSN can be
   brute-forced from an unsalted hash), or a hard-coded key and IV (see `algorithms.md`).
4. **Sensitive data in a cookie or browser storage.** Also CWE-315 in `secrets.md`.

## Safe Shapes

- goodG2B: the field stored is not sensitive (display name, preferences).
- goodB2G: the same write with field encryption, tokenisation or store-level encryption.

## False Positive Traps

- Full-disk or managed database encryption at rest does not protect against an attacker
  who reads through the app or a database dump. Report it as `low` with that context
  rather than dropping it, unless the repo shows field-level protection.
- Test fixtures and seed data with obviously fake values are `info`.
- A name match alone is not enough: `dob_format` or `ssn_regex` are not data. Read the line.

## Severity guide

Government ids, card numbers and health data in clear: high. Dates of birth, bank
account numbers: medium. Other personal data: low, and note privacy law context (359 is
info-exposure's when the data is shown to the wrong reader).
