# Path and Files

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

File system access steered by untrusted data or racing other processes: path traversal
(CWE-22, with relative 23 and absolute 36 children), external control of a file name
(73), link following (59), insecure temporary files (377, 378, 379) and time-of-check to
time-of-use races (367).

## Sources

Untrusted source kinds that can carry a file name or path segment: `http-input`,
`network-read`, `console-read`, `env-read` (`HOME`, `TMP`, `TEMP`), `property-read`,
`file-read` (a path listed in a file), `cli-arg`, archive entry names. Juliet's good
source is a fixed relative name such as `"file.txt"`.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `traversal.md` | 22, 23, 36, 73, 59 | file-path | Joining input into paths, absolute paths, archive entries, symlinks |
| `temp-and-race.md` | 377, 378, 379, 367 | file-path | Temporary files and check-then-use races |

## Juliet Cases Studied

CWE23_Relative_Path_Traversal and CWE36_Absolute_Path_Traversal (C: `char`/`wchar_t` x
`connect_socket`, `listen_socket`, `console`, `environment`, `file` x `fopen`, `open`,
`ifstream`, `ofstream`, `w32CreateFile`; Java: `connect_tcp`, `getParameter_Servlet`,
`Property`, `PropertiesFile` into `File`), CWE377_Insecure_Temporary_File, CWE378_
Temporary_File_Creation_With_Insecure_Perms (Java), CWE379_Temporary_File_Creation_in_
Insecure_Dir, CWE367_TOC_TOU. CWE-22, 59 and 73 have no Juliet cases and come from CWE
guidance.
