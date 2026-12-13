# Injection: Queries

Part of `index.md`. CWE-89 SQL, 90 LDAP, 643 XPath, including second order.

## Sinks

| CWE | Sink kind | C/C++ | Java |
|-----|-----------|-------|------|
| 89 | `sql-query` | string-built query to any DB API | `Statement.execute*`, `addBatch`, string concat into `prepareStatement` |
| 90 | `ldap-query` | `ldap_search_ext_s` filter | `DirContext.search` filter |
| 643 | `xpath-query` | n/a | `XPath.evaluate`, `compile` |

Other languages: Python `cursor.execute` with `+`, `%`, `format` or f-strings, ORM `raw`
and `extra`; JS template literals into `query`; Go `fmt.Sprintf` into `db.Query`.

## Sanitisers

| Kind | Notes |
|------|-------|
| `parameterise` | Prepared statement with `?` or named parameters, LDAP or XPath variable binding. Strongest fix |
| `allowlist` | Required for identifiers (table, column, sort order), which cannot be bound |
| `type-convert` | Integer or UUID parse that rejects everything else |
| `encode` | Context escaping (LDAP filter escape). Weaker. Check it matches the grammar |

## Unsafe Shapes

1. **Concatenate then execute.** `"... where name='" + data + "'"`. Patterns: all.
2. **Prepared statement built by concatenation.** `prepareStatement("... '" + data + "'")`
   is still injection. Patterns: `direct`, `via-global`.
3. **Second order.** Data stored in a DB or file by one request, read and executed by
   another. Pattern: `via-storage`.

## Safe Shapes

- goodG2B: a literal value concatenated into the same query.
- goodB2G: `PreparedStatement` with `setString`, `cursor.execute(sql, (value,))`.

## False Positive Traps

- A query built from constants plus `?` placeholders is safe even if it looks concatenated.
- Identifiers joined from a fixed allowlist map are goodB2G.
