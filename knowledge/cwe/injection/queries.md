# Injection: Queries

Part of `index.md`. CWE-89 SQL, 90 LDAP, 643 XPath, 943 NoSQL, including second order.

## Sinks

| CWE | Sink kind | C/C++ | Java |
|-----|-----------|-------|------|
| 89 | `sql-query` | string-built query to any DB API | `Statement.execute*`, `addBatch`, string concat into `prepareStatement` |
| 90 | `ldap-query` | `ldap_search_ext_s` filter | `DirContext.search` filter |
| 643 | `xpath-query` | n/a | `XPath.evaluate`, `compile` |
| 943 | `sql-query` | `mongoc_collection_find*` with a filter from input | `Document.parse(data)`, `BasicDBObject("$where", data)` |

Other languages: Python `cursor.execute` with `+`, `%`, `format` or f-strings, ORM `raw`
and `extra`; JS template literals into `query`; Go `fmt.Sprintf` into `db.Query`.
NoSQL (943) per language is in `knowledge/languages/<lang>.md`, row `sql-query (NoSQL)`.

NoSQL injection has two shapes that SQL does not:
- **Code in the query.** MongoDB `$where`, `mapReduce` and `$function` run JavaScript on
  the server. Input placed inside that string is code injection, as with `eval`.
- **Operators in the value.** A JSON body parsed into objects lets `{"$ne": ""}` or
  `{"$gt": ""}` replace a plain value, so `find({user: body.user, pass: body.pass})`
  matches any record. No string is built, so a concatenation search misses it.

## Sanitisers

| Kind | Notes |
|------|-------|
| `parameterise` | Prepared statement with `?` or named parameters, LDAP or XPath variable binding. Strongest fix |
| `type-convert` (NoSQL) | Cast each filter value to a string or number before the query (`String(x)`, `str(x)`), or reject objects; `mongo-sanitize` strips `$` keys |
| `allowlist` | Required for identifiers (table, column, sort order), which cannot be bound |
| `type-convert` | Integer or UUID parse that rejects everything else |
| `encode` | Context escaping (LDAP filter escape). Weaker. Check it matches the grammar |

## Unsafe Shapes

1. **Concatenate then execute.** `"... where name='" + data + "'"`. Patterns: all.
2. **Prepared statement built by concatenation.** `prepareStatement("... '" + data + "'")`
   is still injection. Patterns: `direct`, `via-global`.
3. **Input in `$where`.** `{$where: `this.a > '${input}'`}`. Pattern: `direct`.
4. **Object from the body used as a filter value.** `findOne({userName: req.body.userName})`
   with a JSON body parser enabled. Pattern: `direct`. Severity depends on what the
   query guards: a login or an ownership check is high, a search is low.
5. **Second order.** Data stored in a DB or file by one request, read and executed by
   another. Pattern: `via-storage`.

## Safe Shapes

- goodG2B: a literal value concatenated into the same query.
- goodB2G: `PreparedStatement` with `setString`, `cursor.execute(sql, (value,))`.

## False Positive Traps

- A query built from constants plus `?` placeholders is safe even if it looks concatenated.
- Identifiers joined from a fixed allowlist map are goodB2G.
- A NoSQL filter value that only comes from a URL-encoded form parser with `extended:
  false` is always a string, so operator injection is not possible there. JSON bodies and
  `qs`-style parsers (`extended: true`, `a[$ne]=1`) do produce objects.
