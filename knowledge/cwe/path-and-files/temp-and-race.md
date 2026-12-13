# Path and Files: Temporary Files and Races

Part of `index.md`. CWE-377, 378, 379 insecure temporary files and 367 check-then-use.

## Sinks

| Sink kind | C/C++ | Java | Others |
|-----------|-------|------|--------|
| temp file | `tmpnam`, `tempnam`, `mktemp`, `_mktemp`, predictable names | `File.createTempFile` with world-readable perms, fixed names in `/tmp` | Python `tempfile.mktemp` |
| check then use | `access` or `stat` then `fopen`, `lstat` then `open` | `File.exists` then create or open | `os.path.exists` then `open` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| safe temp API | `mkstemp`, `tmpfile` on a private dir, `Files.createTempFile` with owner-only permissions, `NamedTemporaryFile` |
| atomic open | `open` with `O_CREAT`, `O_EXCL` and `O_NOFOLLOW`, operate on the file descriptor after the check |

## Unsafe Shapes

1. **Predictable temp name.** `tmpnam`, `mktemp`, fixed names in shared directories.
   Patterns: `direct`.
2. **Check then use.** `if (access(f, W_OK) == 0) fopen(f, "w")`. Pattern: `direct` plus
   time. Any window between check and use counts.

## Safe Shapes

- goodB2G: temp files from `mkstemp` or an owner-only API; checks done on an open file
  descriptor rather than a name.

## False Positive Traps

- `tmpfile()` on modern libc creates an unnamed file safely.
- A race in a directory only the process owner can write is low impact. Rate it.
