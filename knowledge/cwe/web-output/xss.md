# Web Output: Cross-Site Scripting

Part of `index.md`. CWE-79 and its Juliet children 80 (basic), 81 (error message) and
83 (attribute). Stored, reflected and DOM-based forms.

## Sinks

| Language | Server-side sinks | Autoescaping safe form |
|----------|-------------------|------------------------|
| Java | `getWriter().print`, `println`, `sendError(code, data)`, JSP `<%= %>`, `${}` without `fn:escapeXml`, Thymeleaf `th:utext` | JSTL `<c:out>`, Thymeleaf `th:text`, OWASP Encoder `Encode.forHtml` |
| C# | `Response.Write`, `Html.Raw`, `@Html.Raw`, `MvcHtmlString.Create`, `HtmlString` | Razor `@value`, `HttpUtility.HtmlEncode`, `HtmlEncoder.Default` |
| Python | handler returning an f-string of HTML, `Markup(data)`, `mark_safe`, `\|safe`, `{% autoescape off %}`, `render_template_string` with data in the template | Jinja2 with autoescape on, Django templates, `markupsafe.escape`, `html.escape` |
| JS/TS | `res.send` of built HTML, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, jQuery `.html()`, `$(data)` | `textContent`, React `{value}`, Vue `{{ }}`, Angular interpolation, DOMPurify for HTML that must stay HTML |
| Go | `fmt.Fprintf(w, html)`, `w.Write`, `text/template` used for HTML, `template.HTML(data)`, `template.JS`, `template.URL` | `html/template` (context-aware) |
| C/C++ | CGI `printf` of HTML, embedded web servers writing buffers | Hand-written encoders only. Check every context |
| Rust | `format!` HTML into a body, `askama` or `tera` with `\|safe`, `maud` `PreEscaped`, `Html(format!(...))` | `askama`, `tera`, `maud` default escaping, `html_escape::encode_text` |

## Sanitisers

| Context | Guard that works | Guard that does not |
|---------|------------------|---------------------|
| HTML body | HTML entity encoding of `& < > " '`, autoescaping template | Stripping `<script>` only |
| Quoted attribute | Attribute encoding, value always quoted | HTML-encoding into an unquoted attribute |
| URL attribute (`href`, `src`) | Scheme allowlist (`http`, `https`, relative) then URL encoding | Encoding alone: `javascript:` survives it |
| Script block or event handler | JSON serialise then JS-string encode, or pass data via `data-` attributes | HTML encoding |
| Style | Avoid data in CSS. Allowlist values | HTML encoding |
| Rich HTML kept as HTML | A maintained sanitiser (DOMPurify, Bleach, jsoup `Safelist`, Ammonia, HtmlSanitizer) | Regex tag stripping |

## Unsafe Shapes

1. **Reflected.** Request value concatenated into a response body or an error page.
   Juliet bad: `println("... has value " + data)`. Patterns: all.
2. **Error page.** `sendError(404, data)` or a framework error handler echoing the path
   or a parameter. Juliet CWE-81.
3. **Attribute.** `"<img src=\"" + data + "\">"`; a quote in data breaks out. CWE-83.
4. **Stored.** A field written from input by one route and rendered raw by another.
   Pattern: `via-storage`. Name the writer.
5. **Autoescape bypass.** `|safe`, `Markup`, `mark_safe`, `Html.Raw`, `th:utext`,
   `template.HTML`, `dangerouslySetInnerHTML` on data that came from a source.
6. **DOM.** `location.hash`, `location.search`, `postMessage` data or `document.referrer`
   into `innerHTML`, `eval`, `setTimeout(string)` or `location = data`. Sources and sinks
   are both client-side; the server never sees the payload.
7. **Wrong template engine.** Go `text/template` or a string-format templating helper
   used to emit HTML.

## Safe Shapes

- goodG2B: a literal or server-generated value (an `int()` result, a UUID the server
  made, an enum name) reaches the same writer.
- goodB2G: Juliet replaces `<` and `>` or HTML-encodes before `println`; in real code an
  autoescaping template renders the value in a body or quoted attribute context.

## False Positive Traps

- A JSON API with `application/json` is not XSS unless a client renders the value as
  HTML. Check the client before reporting.
- `int`, `float`, `bool` and UUID types cannot carry markup once parsed.
- `Markup("<b>%s</b>") % data` and `format_html` escape the data part. Read the call.
- React and Vue escape by default; only the raw-HTML escape hatches are sinks.
- Admin-only input rendered to the same admin is self-XSS: `low` unless another role sees it.
