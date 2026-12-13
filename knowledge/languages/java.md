# Java

## Scope

Java 8 to 21, Servlet API, JDBC, and the most common frameworks (Spring, Jakarta EE).
Juliet's Java cases cover the core library and servlets. Spring and Jakarta entries are
from general knowledge and marked (fw).

## Sources

| Kind | APIs |
|------|------|
| `network-read` | `Socket.getInputStream`, `ServerSocket.accept`, `URLConnection.getInputStream`, `DatagramSocket.receive` |
| `http-input` | `request.getParameter`, `getParameterValues`, `getQueryString`, `getHeader`, `getCookies`, `getInputStream`, `getPathInfo`. (fw) `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, JAX-RS `@QueryParam` |
| `console-read` | `BufferedReader(new InputStreamReader(System.in)).readLine()`, `Scanner(System.in)`, `System.console().readLine()` |
| `file-read` | `FileInputStream`, `Files.readAllLines`, `Properties.load` |
| `env-read` | `System.getenv` |
| `property-read` | `System.getProperty` |
| `db-read` | `ResultSet.getString` and friends (second order) |
| `random` | `java.util.Random`, `Math.random` |
| `deserialised` | `ObjectInputStream.readObject`, XML decoders, JSON polymorphic typing |

## Sinks

| Family | Sink kind | APIs and dangerous argument |
|--------|-----------|-----------------------------|
| injection | `os-command` | `Runtime.exec(String)`, `Runtime.exec(String[])` with `sh -c` or `cmd /c`, `ProcessBuilder` with a shell |
| injection | `sql-query` | `Statement.execute`, `executeQuery`, `executeUpdate`, `addBatch`, `Connection.prepareStatement(concat)`, JPA `createQuery(concat)`, (fw) `JdbcTemplate.query(concat)` |
| injection | `sql-query` (NoSQL) | MongoDB `Document.parse(data)`, `new BasicDBObject("$where", data)`, `Filters.where(data)` |
| injection | `ldap-query`, `xpath-query` | `DirContext.search(filter)`, `XPath.evaluate(expr)` |
| injection | `log-write` | `Logger.info(data)` with CR or LF (117) |
| injection | `reflection` | `Class.forName(data)`, `Method.invoke`, `ScriptEngine.eval` |
| web-output | `http-response` | `response.getWriter().println(data)`, `addCookie`, `setHeader`, `sendRedirect(data)` |
| path-and-files | `file-path` | `new File(data)`, `FileInputStream(data)`, `Paths.get(data)`, `File.createTempFile` |
| crypto | `crypto-call` | `Cipher.getInstance("DES" or ".../ECB/...")`, `MessageDigest.getInstance("MD5")`, `new Random()` for tokens, `SecureRandom.setSeed(const)` |
| crypto | `credential-use` | `DriverManager.getConnection(url, user, literal)`, `PasswordAuthentication` |
| deserialization | `deserialise` | `ObjectInputStream.readObject`, `XMLDecoder.readObject`, Jackson default typing, SnakeYAML `load` |
| resource-and-errors | `regex-test` | `Pattern.matches`, `String.matches`, `replaceAll`, `split` with nested quantifiers on request data; `Pattern.compile(data)` |
| concurrency | `lock-or-thread` | Static or servlet fields written per request, double-checked locking without `volatile`, `thread.run()`, `new Thread` in servlets |
| auth-and-secrets | `credential-use` | `JWT.decode` (no verify), `parseUnsecured`, `csrf().disable()`, `request.getSession()` kept across login, custom filters setting `SecurityContextHolder` |
| external-calls | `http-request`, `socket-connect` | `URL.openConnection`, `openStream`, `HttpClient.send`, `new Socket(host, port)`, `InitialContext.lookup(url)` |

## Sanitisers

| Family | Real fix | Look-alike that is not |
|--------|----------|------------------------|
| injection (SQL) | `PreparedStatement` with `?` and `setString` | `prepareStatement` on a concatenated string |
| injection (OS) | `ProcessBuilder(List)` with fixed program, no shell, allowlist | `replace(";", "")` |
| web-output | context encoder (OWASP Encoder `forHtml`), template auto-escape | `URLEncoder` for HTML context |
| numeric | `Math.addExact`, `multiplyExact`, range checks | checking after the operation |
| path-and-files | `getCanonicalPath()` or `toRealPath()` then `startsWith(base + separator)` | `startsWith` on the raw path |
| deserialization | `ObjectInputFilter`, look-ahead allowlist, no native serialisation | catching `ClassCastException` after `readObject` |
| concurrency | `synchronized`, `volatile` DCL field, holder idiom, `ConcurrentHashMap`, `AtomicInteger`, managed executors | `Collections.synchronizedMap` with check-then-act outside the lock |
| auth-and-secrets | `JWT.require(alg).build().verify`, jjwt `verifyWith(key)`, `changeSessionId()`, `PasswordEncoder.matches` | Checking `alg` from the token header |

## Flow idioms

| Pattern | Idiom to watch |
|---------|----------------|
| `guarded-by-constant` | `static final boolean`, Juliet `IO.STATIC_FINAL_TRUE` |
| `via-global` | static fields, singletons, `ThreadLocal`, servlet context attributes, session attributes |
| `via-container` | `Vector`, `LinkedList`, `HashMap`, arrays, DTOs, records |
| `via-opaque-type` | `Object`, raw generics, `Map<String, Object>` |
| `via-serialization` | `ObjectOutputStream` round trips, JSON, message queues |
| `dynamic-dispatch` | interfaces, abstract classes, Spring beans injected by interface |
| `implicit-call` | constructors, static initialisers, `finalize`, `readObject` hooks, `toString` in logging |
| `via-framework` | annotations, servlet filters, Spring AOP, bean wiring in XML |
| `via-async` | `ExecutorService`, `CompletableFuture`, `@Async`, message listeners |

## Dead and malicious signals

- Classes and methods with no caller may be wired by Spring, servlet `web.xml`, JAX-RS,
  JUnit, `ServiceLoader` (`META-INF/services`) or reflection. Check before calling dead.
- Static initialisers and `readObject` run implicitly and are favoured for hidden code.
- Build files: Maven plugins with `exec`, Gradle tasks that download, `buildSrc`.
- `URLClassLoader` loading remote jars, `Base64` decoded class bytes, `defineClass`.

## Not covered by Juliet

Spring, Jakarta EE, Android, Kotlin interop and reactive stacks. Juliet's servlets show
the raw shapes. Map framework accessors to the same source kinds.
