# Information Exposure: Error Messages

Part of `index.md`. CWE-209 error message containing sensitive information, 210
self-generated error text, 550 server error message, and the info side of 81 (the XSS
side is owned by `../web-output/xss.md`).

## Sinks

| Language | Error-to-client sinks | Debug switches |
|----------|-----------------------|----------------|
| Java | `e.printStackTrace(response.getWriter())`, `getWriter().println(e.toString())`, `sendError(500, e.getMessage())`, Spring `server.error.include-stacktrace=always` | `include-message`, `include-exception`, Tomcat error valve `showReport` |
| C# | `Response.Write(ex.ToString())`, `return BadRequest(ex.Message)`, `app.UseDeveloperExceptionPage()` outside Development, `customErrors mode="Off"` | `ASPNETCORE_ENVIRONMENT=Development` in shipped config |
| Python | `return str(e), 500`, `traceback.format_exc()` in a response, Flask `debug=True`, Django `DEBUG = True` | Werkzeug debugger allows code execution, not just disclosure: rate as code execution |
| JS/TS | `res.status(500).send(err.stack)`, `res.json({ error: err })`, Express default handler with `NODE_ENV` unset | `NODE_ENV=development`, `app.set("env", ...)` |
| Go | `http.Error(w, err.Error(), 500)`, `fmt.Fprintf(w, "%v", err)`, `gin.SetMode(gin.DebugMode)` | Panic recovery middleware that prints the stack |
| C/C++ | `printf` of `strerror`, SQL error text or paths into a socket or CGI output | Debug builds with verbose error paths |
| Rust | `format!("{:?}", err)` into a response, `anyhow` error chains returned to clients, `RUST_BACKTRACE` in responses | Debug-only `Debug` impls exposed in release |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Generic message | Fixed text and an error id to the client; detail to a server log |
| Error mapping | A handler that maps known exceptions to fixed messages and status codes and fails closed for the rest |
| Production config | Debug mode off in the config the product ships, not only in a deployment note |

## Unsafe Shapes

1. **Exception to response.** Juliet bad: `catch (Exception e) { e.printStackTrace(
   response.getWriter()); }`. Patterns: `direct`, `cross-function` (a shared handler).
2. **Database error to response.** SQL text, table names or driver messages returned.
   This also helps injection: cross-reference any injection finding on the same route.
3. **Debug mode shipped.** `DEBUG = True`, `debug=True`, developer exception page in a
   non-development environment. Werkzeug and similar consoles allow code execution.
4. **Error echoes input and secrets.** Validation errors that echo a password field or
   an entire request object.
5. **Distinguishing errors.** Login errors that say whether the user or the password was
   wrong (user enumeration, CWE-204). Note it for auth review.

## Safe Shapes

- goodG2B: the message is a fixed string unrelated to the exception.
- goodB2G: Juliet writes a generic line to the response and the exception to a log; real
  code uses a global error handler that returns a fixed body.

## False Positive Traps

- Errors that only reach a server log are `logs.md` questions, not 209.
- Validation messages naming which field failed are fine if they do not echo secrets.
- `debug=True` inside `if __name__ == "__main__"` used only for local runs is `low`; say
  how the product is deployed if the repository shows it.
