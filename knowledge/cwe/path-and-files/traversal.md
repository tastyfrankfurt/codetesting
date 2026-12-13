# Path and Files: Traversal

Part of `index.md`. CWE-22, 23, 36 traversal, 73 external control of a file name, 59
link following, and archive extraction (zip slip).

## Sinks

| Sink kind | C/C++ | Java | Others |
|-----------|-------|------|--------|
| `file-path` open | `fopen`, `open`, `_wopen`, `CreateFile`, `ifstream`, `ofstream` | `new File(data)`, `FileInputStream`, `FileOutputStream`, `Files.newInputStream`, `Paths.get` | Python `open`, `send_file`; Node `fs.*`, `res.sendFile` |
| `file-path` modify | `remove`, `unlink`, `rename`, `chmod`, `mkdir` | `File.delete`, `renameTo`, `Files.copy` | `os.remove`, `shutil.*` |
| archive | `archive_read_*` | `ZipEntry.getName` then write | `extractall`, `tar.extract` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `canonicalise` | Resolve to a canonical absolute path (`realpath`, `getCanonicalPath`, `toRealPath`, `Path.resolve()`), then check it is inside the base with a separator-aware test (`is_relative_to`, `commonpath`, base plus separator) |
| `allowlist` | File name matched against a fixed set or a strict pattern with no separators or `..` |
| indirect reference | Map an id from input to a server-side path |
| no-follow | `O_NOFOLLOW`, `lstat` checks, `LinkOption.NOFOLLOW_LINKS` for CWE-59 |

Not sanitisers: removing one `../` occurrence, checking `startsWith` before
canonicalising, a plain string prefix test (`/srv/files2` passes `/srv/files`), checking
the extension only, URL-decoding once.

## Unsafe Shapes

1. **Join and open.** `strcat(base, data); fopen(base)` or `new File(baseDir + data)`.
   Patterns: all, often `cross-file`, `via-container`.
2. **Absolute path accepted.** Input used whole as a path (`fopen(data)`). CWE-36.
3. **Check before canonicalise.** `if (!data.contains(".."))` then open after decoding.
   Patterns: `cross-function`.
4. **Archive extraction.** Entry names with `../` written without a canonical check.

## Safe Shapes

- goodG2B: a fixed file name or one from an allowlist reaches the same open call.
- goodB2G: the path is canonicalised and checked against the base directory, or reduced
  to its base name, before the open.

## False Positive Traps

- Paths built only from constants and config the attacker cannot change are goodG2B.
- `getName()` or `basename` of input strips directories and blocks traversal, though
  it may still allow overwriting a file in the base directory.
- A traversal into a directory the process cannot read beyond the intended files may
  be low impact. Rate it, do not drop it.
