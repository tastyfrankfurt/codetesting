# Injection

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Untrusted data parsed as code or syntax by an interpreter: OS shell (CWE-78), SQL (89),
LDAP (90), XPath (643), format strings (134), HTTP headers (113), logs (117), reflection
by name (470), external control of settings (15), loading code from a controlled name or
search path (114, 426, 427), and code eval or template injection (94, 95, 1336). Web page
output (79) belongs to the web-output family.

## Sources

Any untrusted source kind in `knowledge/juliet/source-sink-kinds.md`: `network-read`,
`http-input`, `console-read`, `file-read`, `env-read`, `property-read`, `cli-arg`,
`ipc-read`, and `db-read` for second-order injection. `random` and `boundary-value` are
not injection sources. Juliet uses a fixed string such as `"ls"` or `"foo"` as the good
source.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `command-exec.md` | 78, 15, 114, 426, 427 | os-command, library-load | Shell and process execution, search paths, settings control |
| `code-eval.md` | 94, 95, 1336 | code-eval, template-render | Eval of strings, templates built from data |
| `queries.md` | 89, 90, 643, 943 | sql-query, ldap-query, xpath-query | Query languages including NoSQL, second-order injection |
| `format-and-splitting.md` | 134, 113, 117 | format-string, log-write | Format strings, header and log splitting |
| `reflection.md` | 470 | reflection | Classes, methods and symbols chosen by name. Shared with deserialization |

## Rules across sub-files

- Not sanitisers anywhere in this family: HTML encoding, length checks, trimming
  whitespace, blocklists of a few characters, escaping only quotes in a numeric context.
- The sink behind a constant-false guard is good1: dead code, not injection.
- Second order: a `db-read` or `file-read` source is untrusted when another entry point
  writes that row or file from user data (`queries.md` has the shape).

## Juliet Cases Studied

CWE78_OS_Command_Injection (C: `char`/`wchar_t` x `connect_socket`, `listen_socket`,
`console`, `environment`, `file` x `execl`, `execlp`, `popen`, `system`, `w32_spawnl`;
Java: `connect_tcp`, `getParameter_Servlet`, `Environment`, `PropertiesFile`),
CWE89_SQL_Injection (Java: `execute`, `executeQuery`, `executeUpdate`, `executeBatch`,
`prepareStatement`), CWE90_LDAP_Injection, CWE643_Xpath_Injection, CWE134_Uncontrolled_
Format_String, CWE113_HTTP_Response_Splitting, CWE117_Improper_Output_Neutralization_for_
Logs, CWE470_Unsafe_Reflection, CWE15_External_Control_of_System_or_Configuration_Setting,
CWE114_Process_Control, CWE426_Untrusted_Search_Path, CWE427_Uncontrolled_Search_Path_
Element. CWE-94, 95 and 1336 have no Juliet cases and come from CWE guidance.
Read as text for shape only.
