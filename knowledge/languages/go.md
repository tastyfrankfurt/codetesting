# Go

## Scope

Go 1.20 and later, the standard library, and common web libraries (Gin, Echo, chi,
gRPC). Juliet has no Go. Entries are mapped from Juliet's source and sink kinds using
Go documentation, so review before trusting.

## Sources

| Kind | APIs |
|------|------|
| `http-input` | `r.URL.Query()`, `r.FormValue`, `r.PostForm`, `r.Header.Get`, `r.Cookie`, `r.Body`, `mux.Vars(r)`, Gin `c.Query`, `c.Param`, `c.Bind*`, gRPC request fields |
| `network-read` | `net.Conn.Read`, `bufio.NewReader(conn)`, `http.Get(...).Body` |
| `console-read` | `bufio.NewScanner(os.Stdin)`, `fmt.Scan*` |
| `file-read` | `os.ReadFile`, `os.Open` then `Read`, `io.ReadAll` |
| `env-read` | `os.Getenv`, `os.LookupEnv`, `os.Environ` |
| `cli-arg` | `os.Args`, `flag` package |
| `db-read` | `rows.Scan` (second order) |
| `random` | `math/rand` |

## Sinks

| Family | Sink kind | APIs and dangerous argument |
|--------|-----------|-----------------------------|
| injection | `os-command` | `exec.Command("sh", "-c", data)`, `exec.Command(data)`, `syscall.Exec` |
| injection | `sql-query` | `db.Query(fmt.Sprintf(...))`, `db.Exec("..." + data)`, GORM `Raw` or `Where` with concatenation |
| injection | `sql-query` (NoSQL) | mongo-driver `Find(ctx, bson.M{...})` with values or keys from input, `"$where"` strings |
| injection | template | `text/template` producing HTML, `template.HTML(data)`, `template.JS(data)` conversions |
| web-output | `http-response` | `w.Write([]byte(data))` with HTML content type, `fmt.Fprintf(w, data)`, `http.Redirect(w, r, data, ...)` |
| injection | `format-string` | `fmt.Sprintf(data)` with data as format (output corruption, not memory) |
| path-and-files | `file-path` | `os.Open(filepath.Join(base, data))`, `http.ServeFile`, `os.Create`, `os.Remove`, archive extraction |
| numeric | `arithmetic` | `int32(x)`, `uint(x)` conversions, `make([]T, n)` with input `n`, silent wrap |
| crypto | `crypto-call` | `crypto/md5`, `crypto/sha1` for passwords, `crypto/des`, `crypto/rc4`, `math/rand` for tokens |
| memory (unsafe) | `memory-copy` | `unsafe.Pointer` arithmetic, cgo `C.memcpy`, `reflect.SliceHeader` |
| resource-and-errors | `regex-test` | `regexp` is RE2 (linear time): ReDoS is not possible, but `regexp.Compile(data)` from input is still worth a note |
| concurrency | `lock-or-thread` | Package-level maps written in handlers (each request is a goroutine; concurrent map writes abort the process), `go` without bound or `WaitGroup.Add` first |
| auth-and-secrets | `credential-use` | `jwt.ParseUnverified`, `jwt.Parse` with a key func that ignores `token.Method`, `==` on HMACs or API keys, `gorilla/sessions` with a literal key |
| external-calls | `http-request`, `socket-connect` | `http.Get`, `http.Post`, `http.Client.Do`, `net.Dial`, `net.LookupHost`, `grpc.Dial` |

## Sanitisers

| Family | Real fix | Look-alike that is not |
|--------|----------|------------------------|
| injection (OS) | `exec.Command(fixedProg, arg1, arg2)` with no shell | `strings.ReplaceAll(data, ";", "")` |
| injection (SQL) | `db.Query("... $1", data)` or `?` placeholders | `fmt.Sprintf` with `%q` |
| web-output | `html/template` auto-escaping | `text/template` for HTML |
| path-and-files | `filepath.Clean` plus `strings.HasPrefix(abs, base+sep)`, or `os.Root` (Go 1.24) | `filepath.Join` alone |
| numeric | explicit bound checks before conversion, `math/bits` overflow helpers | relying on panics |
| crypto | `crypto/rand`, `golang.org/x/crypto/bcrypt` or `argon2` | `math/rand` seeded with time |
| external-calls | default `tls.Config` | `InsecureSkipVerify: true` |
| concurrency | `sync.Mutex` held across check and act, `sync.Map`, `atomic`, channels, `errgroup` with a limit | A mutex taken for the read but not the write |
| auth-and-secrets | `jwt.WithValidMethods`, `WithAudience`, `WithExpirationRequired`, `subtle.ConstantTimeCompare`, `hmac.Equal` | `bytes.Equal` on MACs |

## Flow idioms

| Pattern | Idiom to watch |
|---------|----------------|
| `guarded-by-constant` | `const debug = false`, build tags (`//go:build`), `-ldflags -X` set variables |
| `via-global` | package-level `var`, `sync.Once` singletons, `context.Value` |
| `via-container` | structs, maps, slices, embedded structs |
| `via-opaque-type` | `interface{}` and `any` with type assertions |
| `dynamic-dispatch` | interface methods, implemented implicitly (no `implements` keyword) |
| `implicit-call` | `init()` functions in every imported package, `defer`, `String()` methods in `fmt` |
| `via-async` | goroutines and channels, `errgroup`, worker pools |
| `via-framework` | `http.HandleFunc` registration, middleware chains, gRPC service registration |

## Dead and malicious signals

- `init()` runs on import with no visible call. A blank import (`import _ "pkg"`) exists
  only to run `init`. Check what it does.
- `go:generate` directives and `go:linkname` can hide behaviour.
- Unexported functions with no caller are dead unless referenced by `reflect` or
  registered as handlers.

## Not covered by Juliet

All of it. Memory families apply only through `unsafe` and cgo. Integer overflow wraps
silently and is a logic and allocation risk, not a memory one.
