# Injection

## Scope

Untrusted data parsed as code or syntax by an interpreter: OS shell (CWE-78), SQL (89),
LDAP (90), XPath (643), format strings (134), HTTP headers (113), logs (117), reflection
by name (470), external control of settings (15), and loading code from a controlled
name or search path (114, 426, 427). Web page output (79) lives in `web-output.md`.

## Sources

Any untrusted source kind in `knowledge/juliet/source-sink-kinds.md`: `network-read`,
`http-input`, `console-read`, `file-read`, `env-read`, `property-read`, `cli-arg`,
`ipc-read`, and `db-read` for second-order injection. `random` and `boundary-value` are
not injection sources. Juliet uses a fixed string such as `"ls"` or `"foo"` as the good
source.

## Sinks

| CWE | Sink kind | C/C++ | Java |
|-----|-----------|-------|------|
| 78 | `os-command` | `system`, `popen`, `execl`/`execlp`/`execv` with `sh -c`, `_wspawnl` | `Runtime.exec(String)`, `ProcessBuilder` with `sh -c` |
| 89 | `sql-query` | string-built query to any DB API | `Statement.execute*`, `addBatch`, string concat into `prepareStatement` |
| 90 | `ldap-query` | `ldap_search_ext_s` filter | `DirContext.search` filter |
| 643 | `xpath-query` | n/a | `XPath.evaluate`, `compile` |
| 134 | `format-string` | `printf`, `fprintf`, `snprintf`, `vprintf`, `syslog` with data as format | `String.format`, `printf` with data as format |
| 113 | `http-response` header | n/a | `addCookie`, `setHeader`, `addHeader` with CR or LF |
| 117 | `log-write` | `syslog`, log libs | `Logger.log` with CR or LF |
| 470 | `reflection` | `dlsym` by name | `Class.forName(data).newInstance()` |
| 15 | config setter | `SetComputerName`, `setenv` | `Connection.setCatalog(data)` |
| 114, 426, 427 | `library-load` | `LoadLibrary`, `dlopen`, `PATH` or `LD_LIBRARY_PATH` set from data | `System.load`, `loadLibrary` |

## Sanitisers

| Kind | Protects | Notes |
|------|----------|-------|
| `parameterise` | 78, 89, 90, 643 | Exec array with no shell, prepared statement with `?`, LDAP or XPath variable binding. Strongest fix |
| `allowlist` | all | Value must match a fixed set or a strict regex (anchored, no metacharacters) |
| `type-convert` | 78, 89, 90 | `Integer.parseInt`, `strtol` with error check, enum lookup |
| `encode` | 89, 90, 113, 117 | Context-specific escaping. Weaker than parameterise. Check it matches the sink grammar |
| fixed format | 134 | Use `printf("%s", data)`. Data never becomes the format |

Not sanitisers: HTML encoding for SQL, length checks, trimming whitespace, blocklists of
a few characters, escaping only quotes in a numeric context.

## Unsafe Shapes

1. **Concatenate then execute.** `cmd = base + data; exec(cmd)` or
   `"... where name='" + data + "'"`. Flow patterns: all, from `direct` to `cross-file`
   and `via-container`.
2. **Shell wrapper around an array exec.** `execl("/bin/sh","sh","-c",data)`. The array
   form is safe only without a shell. Patterns: `direct`, `cross-function`.
3. **Data as format.** `printf(data)`, `snprintf(buf, n, data)`. Patterns: all.
4. **Prepared statement built by concatenation.** `prepareStatement("... '" + data + "'")`
   is still injection. Patterns: `direct`, `via-global`.
5. **Second order.** Data stored in a DB or file by one request, read and executed by
   another. Pattern: `via-storage`.
6. **Search path control.** Env var or config sets `PATH` or library dirs, then a bare
   name is executed or loaded. Patterns: `via-global`, `via-config`.

## Safe Shapes

- goodG2B: the sink is the same but the value is a literal or a value from an allowlist.
- goodB2G: `PreparedStatement` with `setString`, exec array without a shell,
  `printf("%s\n", data)`, header value with CR and LF removed, `Class.forName` against a
  fixed map of allowed class names.
- Juliet CWE-78 has no B2G form. Treat any shell sink fed by untrusted data as bad unless
  an allowlist dominates it.

## False Positive Traps

- The sink argument is a constant on every reaching path (goodG2B).
- The value went through `parseInt` or an enum lookup that rejects everything else.
- Logging with a fixed format and the data as an argument is not CWE-134.
- A query built from constants plus `?` placeholders is safe even if it looks concatenated.
- The sink is behind a constant-false guard (good1). That is dead code, not injection.
- `ProcessBuilder(list)` with a fixed program and data as one argument is not shell
  injection, but check the program does not itself interpret the argument.

## Juliet Cases Studied

CWE78_OS_Command_Injection (C: `char`/`wchar_t` x `connect_socket`, `listen_socket`,
`console`, `environment`, `file` x `execl`, `execlp`, `popen`, `system`, `w32_spawnl`;
Java: `connect_tcp`, `getParameter_Servlet`, `Environment`, `PropertiesFile`),
CWE89_SQL_Injection (Java: `execute`, `executeQuery`, `executeUpdate`, `executeBatch`,
`prepareStatement`), CWE90_LDAP_Injection, CWE643_Xpath_Injection, CWE134_Uncontrolled_
Format_String, CWE113_HTTP_Response_Splitting, CWE117_Improper_Output_Neutralization_for_
Logs, CWE470_Unsafe_Reflection, CWE15_External_Control_of_System_or_Configuration_Setting,
CWE114_Process_Control, CWE426_Untrusted_Search_Path, CWE427_Uncontrolled_Search_Path_
Element. Read as text for shape only.
