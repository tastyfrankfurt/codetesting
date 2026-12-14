# Rust

## Scope

Rust 2021 edition and later, the standard library, and common crates (tokio, axum,
actix-web, hyper, reqwest, sqlx, diesel, serde). Juliet has no Rust. Entries are mapped
from Juliet's source and sink kinds using Rust documentation, so review before trusting.
Safe Rust removes most of the memory families. They come back inside `unsafe` and FFI.

## Sources

| Kind | APIs |
|------|------|
| `http-input` | axum extractors `Query`, `Path`, `Json`, `Form`, `HeaderMap`. actix-web `web::Query`, `web::Path`, `web::Json`, `HttpRequest::headers`. hyper `Request::uri`, body |
| `network-read` | `TcpStream::read`, tokio `AsyncReadExt::read`, `UdpSocket::recv_from`, `reqwest` response `text()` or `bytes()` |
| `console-read` | `std::io::stdin().read_line`, `lines()` |
| `file-read` | `std::fs::read_to_string`, `File::open` then `read`, config crates |
| `env-read` | `std::env::var`, `var_os`, `vars` |
| `cli-arg` | `std::env::args`, `args_os`, `clap` results |
| `db-read` | `sqlx` rows, diesel query results (second order) |
| `random` | `rand::thread_rng` (CSPRNG today, but check the crate version), `fastrand`, `SmallRng` (not crypto) |
| `deserialised` | `serde_json::from_*`, `bincode::deserialize`, `serde_yaml`, `rmp_serde` |

## Sinks

| Family | Sink kind | APIs and dangerous argument |
|--------|-----------|-----------------------------|
| injection | `os-command` | `Command::new("sh").arg("-c").arg(data)`, `Command::new(data)`, `cmd /C` on Windows, args passed to a program that re-parses them |
| injection | `sql-query` | `sqlx::query(&format!(...))`, `query(&(s + data))`, diesel `sql_query(format!(...))` |
| injection | `sql-query` (NoSQL) | mongodb `find(doc! {...})` with a document built from input, `"$where"` strings |
| injection | `log-write` | `log` or `tracing` macros with untrusted text containing CR or LF |
| web-output | `http-response` | `Html(format!(...data...))`, raw HTML strings in responses, `Redirect::to(data)` |
| path-and-files | `file-path` | `File::open(base.join(data))`, `fs::remove_file`, `fs::write`, `tower_http::services::ServeDir` misconfigured, archive extraction with `tar` or `zip` |
| numeric | `arithmetic` | `+`, `*`, `-` (panic in debug, wrap in release), `as` casts that truncate or change sign silently |
| memory (unsafe) | `memory-copy`, `deref` | `ptr::copy`, `copy_nonoverlapping`, `get_unchecked`, `from_raw_parts`, `transmute`, `set_len`, `MaybeUninit::assume_init`, raw pointer deref |
| memory (FFI) | `memory-copy`, `free-or-release` | `extern "C"` calls, `CString::into_raw` without `from_raw`, `Box::from_raw` twice, `libc::*` |
| resource-and-errors | panic | `unwrap()`, `expect()`, indexing `v[i]`, `slice[a..b]`, integer division by zero on input. Denial of service when reachable from input |
| crypto | `crypto-call` | `md5`, `sha1` crates for passwords, `des` or `rc4` crates, ECB block modes, non-crypto RNG for tokens |
| deserialization | `deserialise` | Large or deeply nested input to `serde` without limits, `bincode` with no size limit |
| resource-and-errors | `regex-test` | `regex` crate is linear time; `fancy_regex` backtracks and can be ReDoS on input |
| concurrency | `lock-or-thread` | `static mut` in `unsafe`, logic races between two `Mutex` sections, raw `libc::signal` handlers that allocate |
| auth-and-secrets | `credential-use` | `dangerous_insecure_decode`, `insecure_disable_signature_validation`, `Validation` with `validate_exp = false`, session stores with a literal key |
| external-calls | `http-request`, `socket-connect` | `reqwest::get`, `reqwest::Client::*`, `hyper::Client` or `hyper_util` client `request`, `ureq`, `TcpStream::connect`, `tokio::net::TcpStream::connect`, `ToSocketAddrs` DNS |

## Sanitisers

| Family | Real fix | Look-alike that is not |
|--------|----------|------------------------|
| injection (OS) | `Command::new(fixed).arg(data)` with no shell, allowlist | `format!` into `sh -c` with escaped quotes |
| injection (SQL) | `sqlx::query("... $1").bind(data)`, `query!` macros, diesel query builder | `format!` before `query` |
| web-output | auto-escaping templates (askama, maud, tera with autoescape) | `format!` HTML with `replace("<", "")` |
| path-and-files | `canonicalize()` then `starts_with(base)`, reject absolute `data` (`Path::join` replaces the base when `data` is absolute) | `join` alone, string `contains("..")` |
| numeric | `checked_*`, `saturating_*`, `try_from` / `try_into` for casts | `as` casts, relying on debug-build panics |
| panic | `?`, `match`, `get()`, `ok_or` | `unwrap` with a comment saying it cannot fail, unverified |
| crypto | `rand::rngs::OsRng`, `argon2`, `bcrypt`, `ring` or `aes-gcm` | `SmallRng` for tokens |
| external-calls | default rustls or native-tls config | `danger_accept_invalid_certs(true)`, custom verifier that accepts all |
| concurrency | Atomics, one `Mutex` guard across check and act, `OnceLock`, `signal_hook::flag` | `unsafe impl Sync` on a type with interior mutability |
| auth-and-secrets | `decode` with `DecodingKey` and `Validation::new(alg)` plus `set_audience`, `subtle::ConstantTimeEq` | `==` on MAC bytes |

## Flow idioms

| Pattern | Idiom to watch |
|---------|----------------|
| `guarded-by-constant` | `const`, `#[cfg(...)]`, `cfg!(debug_assertions)`, Cargo features |
| `via-global` | `static`, `lazy_static!`, `OnceCell`, `OnceLock`, axum `State`, actix `Data` |
| `via-container` | `Vec`, `HashMap`, structs, enums carrying data, `Option` and `Result` |
| `via-opaque-type` | `Box<dyn Any>` with `downcast`, `*mut c_void` across FFI |
| `function-pointer` | closures, `fn` pointers, `Box<dyn Fn>` |
| `dynamic-dispatch` | trait objects (`dyn Trait`), generic trait impls resolved at compile time |
| `implicit-call` | `Drop` impls, `Deref` and `DerefMut`, `From` / `Into`, operator traits, `Display` in formatting |
| `via-framework` | axum routers and extractors, actix handlers and middleware, tower layers |
| `via-async` | `tokio::spawn`, channels (`mpsc`, `broadcast`), `async` streams |
| macro expansion | `macro_rules!` and proc macros generate code the reader does not see. Expand before tracing |

## Dead and malicious signals

- `build.rs` runs at build time with full user rights. Look for network calls, writes
  outside `OUT_DIR`, `Command` runs, env var harvesting and downloaded binaries.
- Proc-macro crates also run arbitrary code at compile time and can inject code into
  every expansion. Review any proc macro from an unknown or newly added dependency.
- `Cargo.toml` changes: new dependencies, git or path sources, `[patch]` overrides,
  typosquatted crate names, `links` keys that pair with `build.rs`.
- `#[no_mangle]`, `#[link_section = ".init_array"]` and `ctor` crate constructors run
  before `main`.
- `include_bytes!` of opaque blobs, `std::mem::transmute` into function pointers.
- Unused items: the compiler warns on dead code unless `#[allow(dead_code)]` hides it.
  An `allow` on a security-relevant function is a signal to read.

## Not covered by Juliet

All of it. For the memory families, start from every `unsafe` block and `extern` item
and apply `knowledge/cwe/memory-buffers/` and `memory-lifetime/` inside them.
Integer overflow panics in debug builds and wraps in release by default
(`overflow-checks`), so say which profile you assumed.
