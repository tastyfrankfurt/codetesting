# Resource and Errors: Return Values

Part of `index.md`. CWE-252 unchecked return value and 253 incorrect check of a return
value. Privilege-drop results (273) are owned by `../access-control/privileges.md`.

## Sinks

Calls whose failure must change what happens next.

| Language | Calls that fail silently when unchecked |
|----------|-----------------------------------------|
| C/C++ | `malloc` family (also 690 in memory-lifetime), `fgets`, `fread`, `fwrite`, `read`, `write`, `snprintf`, `scanf`, `remove`, `rename`, `chdir`, `setuid`, `pthread_mutex_lock`, `RAND_bytes`, `EVP_*`, `SSL_get_verify_result` |
| Java | `File.delete`, `mkdir`, `mkdirs`, `renameTo`, `createNewFile`, `setReadable`, `InputStream.read` count, `Lock.tryLock`, `ExecutorService.awaitTermination` |
| C# | `TryParse` result ignored, `File.Exists` race, `Stream.Read` count, `Monitor.TryEnter`, `HashAlgorithm.TryComputeHash` |
| Python | `subprocess.call` exit code, `os.system` status, `re.match` result used without a `None` check, `hmac.compare_digest` result discarded |
| JS/TS | Promise not awaited (`fs.promises.unlink(p);`), callback `err` argument ignored, `bcrypt.compare` result unused, `crypto.verify` result unused |
| Go | `err` discarded with `_`, `defer f.Close()` on a written file, `rows.Err()` never read, `io.ReadFull` count |
| Rust | `let _ = fallible()`, `.ok();` discarding an error, `#[must_use]` warnings silenced, `unwrap_or_default()` on a security result |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Checked and handled | Result tested against the documented failure value, and the failure path stops or recovers |
| Language enforcement | Rust `Result` propagated with `?`; Go linters (`errcheck`) clean; Java checked exceptions not swallowed |
| Right comparison | The check uses the documented failure value (`-1`, `NULL`, `EOF`, `0`, negative) |

## Unsafe Shapes

1. **Ignored.** Juliet bad (252): `fgets(data, 100, stdin);` with no check, then `data`
   used as if read. Pattern: `direct`.
2. **Wrong check.** Juliet bad (253): `if (fputs(...) == 0)` when failure is `EOF`;
   `if (malloc(...) < 0)`; `if (strstr(...) == 0)` used as success.
3. **Security result discarded.** A signature, password or MAC verify called and its
   boolean ignored. Rate as an auth or crypto bypass, not a quality issue.
4. **Partial read or write.** A read count ignored, so the buffer is assumed full.
5. **Async loss.** A promise or future not awaited, so the error is never seen and the
   next step runs before the operation finished.

## Safe Shapes

- goodG2B: Juliet's good variants call the same function and check it correctly.
- goodB2G: the failure path logs and exits, returns an error, or retries with a bound.

## False Positive Traps

- `printf`, `puts` to stdout and `close` on a read-only file rarely matter: `info`.
- `(void)call()` with a comment saying why is an explicit decision. Read the reason.
- Functions documented never to fail on the given arguments are not 252.
- Report a 252 only when the ignored failure leads to a named wrong state (a buffer used
  unread, a lock not held, a file not written). An unchecked `write` to a client or
  `pthread_create` in a demo is noise: leave it out rather than file it as `info`.
- A wrong comparison (253) that lets a failure pass as success is at least `low`, never
  `info`: it is a real defect even when the effect is small.
