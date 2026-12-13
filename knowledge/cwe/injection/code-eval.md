# Injection: Code Eval and Templates

Part of `index.md`. CWE-94 code injection, 95 eval injection, 1336 template injection.

## Sinks

| Sink kind | Python | JS/TS | Java and others |
|-----------|--------|-------|-----------------|
| `code-eval` | `eval`, `exec`, `compile`, `__import__` of data | `eval`, `new Function`, `setTimeout(string)`, `vm.runIn*` | `ScriptEngine.eval`, `GroovyShell.evaluate`, C# `CSharpScript` |
| `template-render` | `render_template_string`, `jinja2.Template(data)` | template compiled from data (`_.template`, `Handlebars.compile`) | Velocity, Freemarker, Thymeleaf from a data string |

## Sanitisers

| Kind | Notes |
|------|-------|
| fixed template | Render a fixed template file, pass data only as context variables |
| `allowlist` | Data picks among fixed expressions or templates by id |
| sandbox | Sandboxed template environments reduce impact but are not a full fix. Say so |

## Unsafe Shapes

1. **Eval of input.** `eval(request.args["x"])`, `new Function(body)`. Patterns: all.
2. **Template from data.** `render_template_string("Hello " + name)`. The data becomes
   template syntax. Patterns: `direct`, `cross-function`.
3. **Decoded then evaluated.** Data decoded (base64, JSON string) and passed to eval.
   Also a malicious-code lead when the data is embedded, not input.

## Safe Shapes

- goodG2B: eval or template compile of a literal.
- goodB2G: a fixed template rendered with data as a context value, or `ast.literal_eval`
  and `JSON.parse` in place of eval.

## False Positive Traps

- `re.compile`, `compile` on regex objects and SQL `prepare` are not code eval.
- Build-time code generation from repository files is not runtime injection.
