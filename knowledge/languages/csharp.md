# C# and .NET

## Scope

C# 8 and later on .NET 6 and later and .NET Framework 4.x, ASP.NET Core, ADO.NET and
Entity Framework. Juliet has no C#, but C# shares Java's shapes closely. Entries are
mapped from Juliet's Java cases and .NET documentation, so review before trusting.

## Sources

| Kind | APIs |
|------|------|
| `http-input` | `Request.Query`, `Request.Form`, `Request.Headers`, `Request.Cookies`, `Request.Body`, `[FromQuery]`, `[FromBody]`, `[FromRoute]`, model binding |
| `network-read` | `Socket.Receive`, `NetworkStream.Read`, `TcpClient.GetStream`, `HttpClient` response content |
| `console-read` | `Console.ReadLine`, `Console.In` |
| `file-read` | `File.ReadAllText`, `StreamReader`, `FileStream` |
| `env-read` | `Environment.GetEnvironmentVariable` |
| `property-read` | `IConfiguration[...]`, `ConfigurationManager.AppSettings` |
| `cli-arg` | `Main(string[] args)`, `Environment.GetCommandLineArgs` |
| `db-read` | `SqlDataReader` values, EF entities (second order) |
| `random` | `System.Random` |

## Sinks

| Family | Sink kind | APIs and dangerous argument |
|--------|-----------|-----------------------------|
| injection | `os-command` | `Process.Start(data)`, `ProcessStartInfo` with `cmd.exe /c` or `UseShellExecute = true` and data in `FileName` or `Arguments` |
| injection | `sql-query` | `SqlCommand(concat)`, `CommandText = concat`, EF `FromSqlRaw(concat)`, `ExecuteSqlRaw(concat)` |
| injection | `sql-query` (NoSQL) | MongoDB `BsonDocument.Parse(data)`, `Find("{...}" + data)`, `$where` strings |
| injection | `ldap-query`, `xpath-query` | `DirectorySearcher.Filter`, `XPathNavigator.Select(expr)` |
| injection | `reflection` | `Type.GetType(data)`, `Activator.CreateInstance`, `Assembly.Load(data)` |
| web-output | `http-response` | `Html.Raw(data)`, `@Html.Raw`, `HtmlString`, `Response.WriteAsync(html + data)`, `Redirect(data)` |
| path-and-files | `file-path` | `File.Open(Path.Combine(base, data))`, `PhysicalFile`, `File.Delete`, `ZipFile.ExtractToDirectory` (old versions) |
| numeric | `arithmetic` | unchecked arithmetic (default), narrowing casts, `new T[n]` |
| crypto | `crypto-call` | `MD5.Create`, `SHA1.Create` for passwords, `DES`, `TripleDES`, `RC2`, `CipherMode.ECB`, `System.Random` for tokens |
| deserialization | `deserialise` | `BinaryFormatter`, `NetDataContractSerializer`, `LosFormatter`, Json.NET `TypeNameHandling` other than `None` |
| memory (unsafe) | `memory-copy` | `unsafe` blocks, `stackalloc`, `Marshal.Copy`, P/Invoke |
| resource-and-errors | `regex-test` | `Regex.IsMatch`, `Regex.Match`, `new Regex(data)` without a `matchTimeout`; nested quantifiers |
| concurrency | `lock-or-thread` | Static fields and `Dictionary` in singleton services, `async void`, unobserved `Task.Run`, `new Thread` in request code |
| auth-and-secrets | `credential-use` | `ReadJwtToken` (no validation), `TokenValidationParameters` with `Validate*` false, `PasswordSignInAsync(..., lockoutOnFailure: false)`, `[IgnoreAntiforgeryToken]` |
| external-calls | `http-request`, `socket-connect` | `HttpClient.*Async`, `WebClient`, `WebRequest.Create`, `TcpClient.Connect`, `Dns.GetHostEntry` |

## Sanitisers

| Family | Real fix | Look-alike that is not |
|--------|----------|------------------------|
| injection (SQL) | `SqlParameter`, `FromSqlInterpolated`, LINQ queries | `FromSqlRaw($"...{data}")` |
| injection (OS) | fixed `FileName`, `ArgumentList` items, `UseShellExecute = false` | quoting `Arguments` by hand |
| web-output | Razor auto-encoding, `HtmlEncoder.Default.Encode` | `Html.Raw` on encoded-then-decoded data |
| numeric | `checked` blocks, `Math` range checks | default unchecked context |
| path-and-files | `Path.GetFullPath` then `StartsWith(base + separator)`, `Path.GetFileName` | `Path.Combine` alone (rooted `data` wins) |
| crypto | `RandomNumberGenerator`, `Rfc2898DeriveBytes` with high iterations, `AesGcm` | `new Random()` |
| deserialization | `System.Text.Json` without polymorphic type names | `SerializationBinder` with a blocklist |
| concurrency | `lock`, `Interlocked`, `ConcurrentDictionary.GetOrAdd`, `Lazy<T>`, `BackgroundService` | `volatile` on a compound update |
| auth-and-secrets | `ValidateToken` with key, algorithm, issuer, audience and lifetime checks, `lockoutOnFailure: true`, `[ValidateAntiForgeryToken]` | `ValidateLifetime = true` with `RequireExpirationTime = false` |

## Flow idioms

| Pattern | Idiom to watch |
|---------|----------------|
| `guarded-by-constant` | `const`, `#if DEBUG`, `static readonly` |
| `via-global` | static fields, `HttpContext.Items`, session, DI singletons |
| `via-container` | `List<T>`, `Dictionary`, records, DTOs, tuples |
| `via-opaque-type` | `object`, `dynamic`, boxing |
| `function-pointer` | delegates, `Func`, `Action`, events, LINQ lambdas |
| `implicit-call` | constructors, static constructors, finalisers, `Dispose`, property getters, implicit operators, extension methods |
| `via-framework` | controllers, minimal API routes, middleware, filters, DI registration |
| `via-async` | `Task`, `async`/`await`, `IHostedService`, message handlers |

## Dead and malicious signals

- Controllers, Razor pages, hosted services and DI registrations look uncalled. Check
  routing and `Program.cs` before calling them dead.
- `ModuleInitializer` attributes and static constructors run implicitly.
- MSBuild targets with `Exec` or `DownloadFile`, NuGet `install.ps1` and `.targets`
  files run during build.
- `Assembly.Load(byte[])` of decoded or downloaded bytes is a strong signal.

## Not covered by Juliet

All of it, though Java's Juliet cases map almost one-to-one. Memory families apply only
inside `unsafe`, `stackalloc` and P/Invoke.
