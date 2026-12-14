# C and C++

## Scope

C99 to C17 and C++11 to C++20, POSIX and Win32. This is Juliet's primary language, so
most entries come from Juliet functional variants. Framework entries are from general
knowledge.

## Sources

| Kind | APIs |
|------|------|
| `network-read` | `recv`, `recvfrom`, `read` on a socket fd, `accept` then `recv`, `WSARecv`, `InternetReadFile` |
| `console-read` | `fgets(stdin)`, `fscanf(stdin)`, `scanf`, `gets`, `getchar`, `std::cin`, `ReadConsole` |
| `file-read` | `fopen` then `fgets`/`fread`/`fscanf`, `read`, `std::ifstream`, `mmap` |
| `env-read` | `getenv`, `_wgetenv`, `GetEnvironmentVariable`, `environ` |
| `cli-arg` | `argv[]`, `GetCommandLine`, `CommandLineToArgvW` |
| `ipc-read` | `msgrcv`, `mq_receive`, pipe `read`, `shmat`, Windows named pipes |
| `random` | `rand`, `random`, Juliet `RAND32`/`RAND64` |

## Sinks

| Family | Sink kind | APIs and dangerous argument |
|--------|-----------|-----------------------------|
| injection | `os-command` | `system(cmd)`, `popen(cmd)`, `execl/execlp/execle/execv/execvp` with a shell, `_spawnl`, `CreateProcess(lpCommandLine)`, `ShellExecute` |
| injection | `format-string` | first format argument of `printf`, `fprintf`, `sprintf`, `snprintf`, `vprintf`, `syslog`, `wprintf` |
| injection | `library-load` | `dlopen`, `LoadLibrary`, `putenv("PATH=...")`, `setenv("LD_PRELOAD")` |
| memory-buffers | `memory-copy` | `memcpy`, `memmove`, `strcpy`, `strcat`, `strncpy`, `strncat`, `sprintf`, `wcscpy`, `gets`, `std::copy` |
| memory-buffers | `array-index` | `buf[i]`, `*(p+i)`, loop bound from data |
| memory-buffers | `allocation` | `malloc`, `calloc`, `realloc`, `alloca`, `new[]` size |
| memory-lifetime | `free-or-release` | `free`, `delete`, `delete[]`, `fclose`, `CloseHandle`, `munmap` |
| path-and-files | `file-path` | `fopen`, `open`, `CreateFile`, `remove`, `rename`, `tmpnam`, `mktemp`, `access` then `open` |
| injection | `sql-query` (NoSQL) | `mongoc_collection_find_with_opts` with a filter from `bson_new_from_json(input)`; `sqlite3_exec`, `mysql_query` with built strings |
| crypto | `crypto-call` | `CryptEncrypt`, `CryptCreateHash(CALG_MD5)`, OpenSSL `EVP_des_*`, `EVP_rc4`, `*_ecb`, `rand` for keys |
| resource-and-errors | `regex-test` | `std::regex_match`, `regex_search`, PCRE `pcre_exec` with nested quantifiers on input (backtracking engines) |
| concurrency | `lock-or-thread` | `signal`/`sigaction` handlers calling `printf`, `malloc`, `free`; globals written from `pthread_create` workers; `strtok`, `localtime` in threads |
| memory-lifetime | `pointer-cast` | `(int *)char_buf`, `(T *)int_value`, `reinterpret_cast`, `&float_var` passed as `int *`. Byte views (`char *`, `void *`) are not sinks |
| resource-and-errors | `assertion` | `assert(expr)` on input or on a value a caller controls |
| auth-and-secrets | `credential-use` | `strcmp` on passwords, PAM conversation code, `jwt_decode` without a key, `memcmp` on HMACs |
| external-calls | `socket-connect`, `http-request` | `connect`, `getaddrinfo`, `curl_easy_setopt(CURLOPT_URL)`, `WinHttpOpenRequest`, `InternetOpenUrl` |

## Sanitisers

| Family | Real fix | Look-alike that is not |
|--------|----------|------------------------|
| injection | `execv` with an argv array and no shell, allowlist, `printf("%s", s)` | quoting with `"` around data, removing `;` only |
| memory-buffers | check against `sizeof(dest)` on arrays, `snprintf(dest, sizeof dest, ...)`, terminate after `strncpy` | `sizeof` on a pointer, bound by source length |
| numeric | check both bounds before the operation, `__builtin_*_overflow` | checking after the operation |
| memory-lifetime | `p = NULL` after `free`, RAII, `unique_ptr` | checking a copy of the pointer |
| path-and-files | `realpath` then prefix check, `mkstemp`, `O_EXCL` with `O_NOFOLLOW` | `strstr(path, "..")` before decoding |
| concurrency | `volatile sig_atomic_t` flag set in the handler, `std::mutex` with `lock_guard`, `std::atomic`, `_r` functions | `volatile` alone for shared data between threads |
| auth-and-secrets | `jwt_decode` with the key and algorithm checked, `CRYPTO_memcmp` | `strcmp` on secrets, a key read but never compared |

## Flow idioms

| Pattern | Idiom to watch |
|---------|----------------|
| `guarded-by-constant` | macros, `#define`, `#ifdef`, `static const`, `constexpr` |
| `alias`, `union-or-overlay` | multiple pointers, references, unions, `reinterpret_cast` |
| `via-opaque-type` | `void *` user-data arguments in callbacks and thread starts |
| `function-pointer` | callback tables, `qsort` comparators, signal handlers, vtables |
| `implicit-call` | constructors, destructors, copy and move operators, static initialisers, `__attribute__((constructor))` |
| `via-container` | arrays of structs, `std::vector`, `std::map`, linked lists |
| `via-async` | `pthread_create`, `std::thread`, `std::async`, completion callbacks |

## Preprocessor and wrapper traps

Read macros and helpers before judging a path. Small benchmarks such as CASTLE hide the
answer here on purpose, and real code does it by accident.

| Trap | What it changes |
|------|-----------------|
| `#define NDEBUG` after `#include <assert.h>` | Asserts stay live; only a define before the include, or `-DNDEBUG`, removes them |
| `#define false 1`, `#define TRUE 0`, redefined `NULL` or `free` | Conditions and calls mean the opposite of how they read |
| Helper that `exit`s on failure (`xmalloc`, `die`) | Callers need no NULL check |
| Macro that frees or returns (`CHECK_NULL(p)`) | A later `free` or use may be a double free or use after free |
| Pointer swap helper `f(&a, &b)` | Which block a name holds changes after the call |
| `scanf("%9d")`, `"%19s"` width | Bounds the read: compare the width with the buffer size minus one |
| `printf("%s", s)` | Safe format; only a non-literal first format argument is CWE-134 |

## Dead and malicious signals

- Functions with `static` linkage and no caller are dead. Non-static may be called from
  other translation units or by `dlsym`.
- `__attribute__((constructor))`, `DllMain`, `.init_array` and global object
  constructors run before `main`. Malicious code likes these.
- Build files: Makefile, CMake `execute_process`, `file(DOWNLOAD)`, configure scripts.
- Inline assembly, self-modifying code, `mprotect` with `PROT_EXEC` on data buffers.

## Not covered by Juliet

C++20 coroutines, modern frameworks (Qt signals, Boost.Asio handlers), embedded RTOS
APIs, and kernel code. Treat these as `via-framework` or `via-async` and trace by hand.
