# Path and Files

## Scope

File system access steered by untrusted data or racing other processes: path traversal
(CWE-22, with relative 23 and absolute 36 children), link following (59), insecure
temporary files (377, 378, 379) and time-of-check to time-of-use races (367).

## Sources

Untrusted source kinds that can carry a file name or path segment: `http-input`,
`network-read`, `console-read`, `env-read` (`HOME`, `TMP`, `TEMP`), `property-read`,
`file-read` (a path listed in a file), `cli-arg`, archive entry names. Juliet's good
source is a fixed relative name such as `"file.txt"`.

## Sinks

| Sink kind | C/C++ | Java |
|-----------|-------|------|
| `file-path` open | `fopen`, `open`, `_wopen`, `CreateFile`, `ifstream`, `ofstream` | `new File(data)`, `FileInputStream`, `FileOutputStream`, `Files.newInputStream`, `Paths.get` |
| `file-path` modify | `remove`, `unlink`, `rename`, `chmod`, `mkdir` | `File.delete`, `renameTo`, `Files.copy` |
| temp file | `tmpnam`, `tempnam`, `mktemp`, `tmpfile` with predictable name, `_mktemp` | `File.createTempFile` with world-readable perms, file in `/tmp` by fixed name |
| check then use | `access` or `stat` then `fopen`, `lstat` then `open` | `File.exists` then create or open |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `canonicalise` | Resolve to a canonical absolute path (`realpath`, `getCanonicalPath`, `toRealPath`), then check it starts with the allowed base directory plus a separator |
| `allowlist` | File name matched against a fixed set or a strict pattern with no separators or `..` |
| indirect reference | Map an id from input to a server-side path |
| safe temp API | `mkstemp`, `tmpfile` on a private dir, `Files.createTempFile` with owner-only permissions |
| atomic open | `open` with `O_CREAT`, `O_EXCL` and `O_NOFOLLOW`, operate on the file descriptor after the check |

Not sanitisers: removing one `../` occurrence, checking `startsWith` before
canonicalising, checking the extension only, URL-decoding once.

## Unsafe Shapes

1. **Join and open.** `strcat(base, data); fopen(base)` or
   `new File(baseDir + data)`. Patterns: all, often `cross-file`, `via-container`.
2. **Absolute path accepted.** Input used whole as a path (`fopen(data)`). CWE-36.
3. **Check before canonicalise.** `if (!data.contains(".."))` then open after decoding.
   Patterns: `cross-function`.
4. **Predictable temp name.** `tmpnam`, `mktemp`, fixed names in shared directories.
   Patterns: `direct`.
5. **Check then use.** `if (access(f, W_OK) == 0) fopen(f, "w")`. Pattern: `direct` plus
   time. Any window between check and use counts.
6. **Archive extraction.** Entry names with `../` written without a canonical check
   (zip slip).

## Safe Shapes

- goodG2B: a fixed file name or one from an allowlist reaches the same open call.
- goodB2G: the path is canonicalised and checked against the base directory, or reduced
  to its base name, before the open. Temp files use `mkstemp` or an owner-only API.

## False Positive Traps

- Paths built only from constants and config the attacker cannot change are goodG2B.
- `getName()` or `basename` of input strips directories and blocks traversal, though
  it may still allow overwriting a file in the base directory.
- A traversal into a directory the process cannot read beyond the intended files may
  be low impact. Rate it, do not drop it.
- `tmpfile()` on modern libc creates an unnamed file safely.

## Juliet Cases Studied

CWE23_Relative_Path_Traversal and CWE36_Absolute_Path_Traversal (C: `char`/`wchar_t` x
`connect_socket`, `listen_socket`, `console`, `environment`, `file` x `fopen`, `open`,
`ifstream`, `ofstream`, `w32CreateFile`; Java: `connect_tcp`, `getParameter_Servlet`,
`Property`, `PropertiesFile` into `File`), CWE377_Insecure_Temporary_File, CWE378_
Temporary_File_Creation_With_Insecure_Perms (Java), CWE379_Temporary_File_Creation_in_
Insecure_Dir, CWE367_TOC_TOU. CWE-22 and CWE-59 have no Juliet cases and come from CWE
guidance.
