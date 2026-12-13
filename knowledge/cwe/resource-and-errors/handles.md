# Resource and Errors: Handles

Part of `index.md`. CWE-404 improper shutdown or release, 459 incomplete cleanup, 772
missing release of a resource after its lifetime, 775 missing release of a file
descriptor. Heap memory leaks (401) are owned by `../memory-lifetime/release.md`.

## Sinks

| Language | Acquire calls | Scoped release that always runs |
|----------|---------------|--------------------------------|
| C/C++ | `fopen`, `open`, `socket`, `accept`, `CreateFile`, `opendir`, `popen`, `mmap`, `dlopen` | Matching `fclose`, `close`, `CloseHandle`, `closedir`, `pclose`, `munmap`; RAII wrappers, `std::fstream`, `unique_ptr` with a deleter |
| Java | `FileInputStream`, `Socket`, `Connection`, `Statement`, `ResultSet`, `RandomAccessFile` | `try (...) {}` try-with-resources; `finally { close(); }` |
| C# | `FileStream`, `SqlConnection`, `HttpClient` created per request, `Process` | `using` statement or declaration, `IDisposable` called in `finally` |
| Python | `open`, `socket.socket`, DB connections, `tempfile.mkstemp` | `with` blocks; `mkstemp` needs both `os.close(fd)` and removal |
| JS/TS | `fs.open`, `net.connect`, DB pool clients from `pool.connect()` | `finally { client.release() }`, stream `pipeline` that closes on error |
| Go | `os.Open`, `net.Dial`, `http.Get` (body), `sql.Rows`, `time.NewTicker` | `defer f.Close()` right after the error check, `defer resp.Body.Close()`, `defer rows.Close()`, `ticker.Stop()` |
| Rust | `File::open`, `TcpStream::connect` | Released by `Drop`; leaks only through `mem::forget`, `Box::leak`, `Rc` cycles or `into_raw_fd` without `from_raw_fd` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Scoped release | `with`, `using`, try-with-resources, `defer`, RAII. Strongest |
| `finally` | Release in `finally`, guarded against the resource never being opened |
| Matching function | Release with the function that matches the acquire (`fclose` for `fopen`, `pclose` for `popen`, `CloseHandle` for `CreateFile`) |
| Cleanup on every exit | Temp files and directories removed on success and on error |

## Unsafe Shapes

1. **Early return leak.** The resource is opened, an error branch returns, and only the
   success path closes it. Juliet bad (772, 775): `fopen` with no `fclose`. Pattern:
   `direct`. Read every `return` and `throw` between acquire and release.
2. **Wrong release.** Juliet bad (404): `fopen` closed with `close`, `CreateFile` closed
   with `fclose`, `new` socket closed with `free`.
3. **Incomplete cleanup.** Juliet bad (459): temp file created and never deleted; a
   partially written file left behind on error.
4. **Leak per request.** A handle opened per request in a long-running server without
   release. Remote clients can exhaust descriptors or pool connections: rate higher.
5. **Go body leak.** `resp, err := http.Get(u)` without `defer resp.Body.Close()`.

## Safe Shapes

- goodG2B: the resource is acquired and released in the same straight-line block.
- goodB2G: Juliet's good variants add the matching close; real code uses a scoped form.

## False Positive Traps

- Handles held for the process lifetime on purpose (a log file, a listening socket).
- Handles closed in a caller or a destructor: follow ownership before reporting.
- Short-lived CLI tools exiting right after the leak are `info`.
