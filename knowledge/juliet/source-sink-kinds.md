# Source and Sink Kinds

The `kind` vocabulary for nodes in the data-flow map. Juliet's functional variants name a
small, repeated set of sources and sinks. They are generalised here into language-neutral
kinds. Concrete APIs per language live in `knowledge/languages/<lang>.md`.

## Source kinds

| Kind | Juliet functional variant names | Trust | Typical CWEs it feeds |
|------|--------------------------------|-------|-----------------------|
| `network-read` | `connect_socket`, `listen_socket` (C), `connect_tcp`, `listen_tcp`, `URLConnection` (J) | untrusted | all injection, memory, numeric |
| `http-input` | `getParameter_Servlet`, `getQueryString_Servlet`, `getCookies_Servlet`, headers (J) | untrusted | injection, web-output, path |
| `console-read` | `console`, `fgets`, `fscanf` (C), `console_readLine`, `readLine` (J) | untrusted | numeric, memory, injection |
| `file-read` | `file` (C), `File`, `PropertiesFile` (J) | depends on who writes the file | injection, path, numeric |
| `env-read` | `environment` (C), `Environment` (J) | untrusted in most threat models | injection, path, 426, 427 |
| `property-read` | `Property` (J, `System.getProperty`) | depends on deployment | injection, path |
| `db-read` | `database` (J) | stored data, second-order taint | injection, web-output |
| `cli-arg` | `argv`, `main(String[] args)` | untrusted for setuid or services | injection, memory |
| `random` | `rand` (C), `random` (J) | not attacker-chosen, but unbounded | numeric, crypto (338) |
| `boundary-value` | `large`, `negative`, `zero`, `max`, `min`, `fixed` | fixed but dangerous | numeric, memory |
| `ipc-read` | pipes, shared memory, message queues | untrusted across a trust boundary | all |
| `deserialised` | object read from bytes | untrusted if bytes are | deserialization, all |
| `sensitive-field` | none (CWE guidance): a value named as personal, financial or secret data (`ssn`, `dob`, card, bank account, password, health) | trusted but confidential | crypto-and-secrets (312, 256), info-exposure (359, 532) |

`boundary-value` is Juliet's way of making a fixed value harmful: `data = INT_MAX` then
`data + 1`. It is a G2B source for injection but a bad source for numeric flaws. Trust is
decided per family, not per source.

`sensitive-field` is about confidentiality, not taint. It marks where personal or secret
data enters the code so hunters can follow it to storage, logs, responses and outbound
calls. The mapper tags it in addition to any taint source on the same value.

## Sink kinds

| Kind | Examples of the operation | Family |
|------|---------------------------|--------|
| `os-command` | shell or process execution | injection |
| `sql-query` | building or running a database query, SQL or NoSQL (MongoDB filters, `$where`) | injection |
| `ldap-query`, `xpath-query` | directory or XML queries | injection |
| `format-string` | printf-family format argument | injection |
| `code-eval` | evaluate or compile a string as code (`eval`, `exec`, `new Function`) | injection (94, 95) |
| `template-render` | build a server-side template from a string | injection (1336) |
| `log-write` | writing to logs | injection (117), info-exposure |
| `http-response` | writing to a page, header, cookie or redirect | web-output |
| `file-path` | open, create, delete, include by name | path-and-files |
| `library-load` | load a library or executable by name or search path | injection (114, 426, 427) |
| `memory-copy` | copy, move, concatenate into a buffer | memory-buffers |
| `array-index` | index or pointer arithmetic with a computed offset | memory-buffers |
| `allocation` | size argument to an allocator | memory-buffers, numeric, resource |
| `free-or-release` | free, delete, close, dispose | memory-lifetime |
| `deref` | dereference of a pointer or reference | memory-lifetime |
| `arithmetic` | add, subtract, multiply, cast, divide | numeric |
| `crypto-call` | cipher, hash, key, random for security | crypto-and-secrets |
| `credential-use` | password, key or token passed to an auth API; token decode or verify; session login | crypto-and-secrets, auth-and-secrets |
| `deserialise` | decode bytes into objects | deserialization |
| `reflection` | load a class or call a method by name | injection (470) |
| `http-request` | outbound HTTP or HTTPS call | external-calls |
| `socket-connect` | outbound TCP, UDP or DNS | external-calls |
| `download-exec` | fetch code or data and run or load it | external-calls, malicious-code |
| `regex-test` | matching input against a regular expression (`test`, `match`, `re.search`, `Regex.IsMatch`) | resource-and-errors (1333) |
| `lock-or-thread` | lock, unlock, thread start, signal handler registration, shared static | resource-and-errors, concurrency |
| `pointer-cast` | cast between unrelated pointer types, or between an integer and a pointer | memory-lifetime (704, 843, 822) |
| `assertion` | `assert` and its kin on a value the program does not control | resource-and-errors (617) |
| `recursion` | a call that re-enters the calling function, directly or through others | resource-and-errors (674) |
| `loop-bound` | a loop whose exit depends on data or on an update in the body | resource-and-errors (834, 835) |
| `return-check` | the test of a call's result against its failure value | resource-and-errors (252, 253) |

## Sanitiser kinds

| Kind | Meaning |
|------|---------|
| `allowlist` | Value checked against a fixed set of allowed values |
| `range-check` | Numeric value checked for both bounds before use |
| `length-check` | Size checked against the destination capacity |
| `parameterise` | Value bound as data, never parsed as code (prepared statement, exec array) |
| `encode` | Output encoding for the sink's context (HTML, URL, shell, LDAP) |
| `canonicalise` | Path resolved then checked against a base directory |
| `type-convert` | Parsed into a narrow type (integer, enum, UUID) that cannot carry syntax |
| `null-check` | Pointer or result checked before use |

A sanitiser only counts for the families its kind protects. The family files say which.
