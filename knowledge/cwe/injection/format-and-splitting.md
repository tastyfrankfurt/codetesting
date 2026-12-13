# Injection: Format Strings, Header and Log Splitting

Part of `index.md`. CWE-134 format string, 113 HTTP response splitting, 117 log
neutralisation. The info-exposure family references this file for log sinks.

## Sinks

| CWE | Sink kind | C/C++ | Java |
|-----|-----------|-------|------|
| 134 | `format-string` | `printf`, `fprintf`, `snprintf`, `vprintf`, `syslog` with data as format | `String.format`, `printf` with data as format |
| 113 | `http-response` header | n/a | `addCookie`, `setHeader`, `addHeader` with CR or LF |
| 117 | `log-write` | `syslog`, log libs | `Logger.log` with CR or LF |

## Sanitisers

| Kind | Protects | Notes |
|------|----------|-------|
| fixed format | 134 | `printf("%s", data)`. Data never becomes the format |
| strip CR and LF | 113, 117 | Remove or encode `\r` and `\n` before the header or log call |
| framework guard | 113 | Header APIs that reject newlines. Check the version |

## Unsafe Shapes

1. **Data as format.** `printf(data)`, `snprintf(buf, n, data)`. Patterns: all.
2. **Newline into a header.** `response.setHeader("Location", data)` with raw input.
3. **Forged log lines.** Input with `\n` written to a log that others parse or trust.

## Safe Shapes

- goodG2B: a literal format or header value.
- goodB2G: a fixed format with data as an argument, a header value with CR and LF removed.

## False Positive Traps

- Logging with a fixed format and the data as an argument is not CWE-134.
- Structured (JSON) loggers that escape newlines are goodB2G for CWE-117.
