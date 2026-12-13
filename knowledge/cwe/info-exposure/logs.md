# Information Exposure: Logs and Debug Output

Part of `index.md`. CWE-532 sensitive data in a log file, 533 server log, 534 debug log,
535 shell error message, and 526 secrets in environment variable dumps. Log forging
(117) is owned by `../injection/format-and-splitting.md`.

## Sinks

| Language | Log and debug sinks |
|----------|---------------------|
| Java | `Logger.info/debug/warn/error`, `log.debug("... {}", password)`, `System.out.println`, `System.err`, `printStackTrace()` to stderr |
| C# | `ILogger.Log*`, `Console.WriteLine`, `Debug.WriteLine`, `Trace.Write`, Serilog destructuring `{@user}` of whole objects |
| Python | `logging.*`, `logger.*`, `print`, `pprint` of request objects, `logging.debug(request.headers)` |
| JS/TS | `console.log`, `console.error`, `winston`, `pino`, `morgan` with headers, `debug(...)` |
| Go | `log.Printf`, `fmt.Println`, `zap`, `logrus` `WithFields`, `slog` with whole structs |
| C/C++ | `syslog`, `fprintf(stderr, ...)`, `OutputDebugString`, `printf` in daemons |
| Rust | `log::info!` and friends, `tracing` spans with `?value`, `println!`, `eprintln!`, `dbg!`, `#[derive(Debug)]` on secret-holding structs |
| Shell | `set -x` in scripts that handle secrets, `env` or `printenv` in CI output |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Redaction | Field-level masking (`****`), structured logging with an allowlist of fields |
| Secret wrapper types | Types whose `toString`, `Debug` or `__repr__` hide the value (`SecretStr`, `secrecy::Secret`, `SecureString`) |
| Hash or truncate | Log a hash prefix or last four digits, not the value |
| Level and sink control | Debug logs off in production *and* not routed to a shared store |

## Unsafe Shapes

1. **Secret in a log call.** Juliet bad (CWE-532, 533, 534): a password read from the
   console or a property is passed to `log` or `println`. Patterns: `direct`,
   `via-global`, `cross-function`.
2. **Whole object logged.** Logging a request, user or config object whose fields
   include a password, token or card number. The secret is one level down; read the type.
3. **Headers logged.** Access logs or debug middleware that print `Authorization`,
   `Cookie` or `Set-Cookie`.
4. **Shell error.** CWE-535: a command's stderr, which may echo arguments with secrets,
   written to a user-visible place.
5. **Environment dump.** CWE-526: `printenv`, `os.environ` or `process.env` printed or
   returned, exposing every injected secret.

## Safe Shapes

- goodG2B: the logged value is not sensitive (an event name, a count, a user id).
- goodB2G: the value is redacted, hashed or replaced by a fixed message before the call.

## False Positive Traps

- Logging that a login failed, with the user name, is normal. Logging the attempted
  password is the finding.
- Debug calls compiled out of release builds (`#ifdef DEBUG`, `debug_assert!`, `dbg!` in
  tests) are `info`. Check the build flags.
- Test and fixture files are not shipped. Check the path.
