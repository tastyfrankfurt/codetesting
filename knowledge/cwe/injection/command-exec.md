# Injection: Command Execution

Part of `index.md`. CWE-78 shell and process execution, 15 settings control, 114, 426
and 427 library and search path control.

## Sinks

| CWE | Sink kind | C/C++ | Java |
|-----|-----------|-------|------|
| 78 | `os-command` | `system`, `popen`, `execl`/`execlp`/`execv` with `sh -c`, `_wspawnl` | `Runtime.exec(String)`, `ProcessBuilder` with `sh -c` |
| 15 | config setter | `SetComputerName`, `setenv` | `Connection.setCatalog(data)` |
| 114, 426, 427 | `library-load` | `LoadLibrary`, `dlopen`, `PATH` or `LD_LIBRARY_PATH` set from data | `System.load`, `loadLibrary` |

## Sanitisers

| Kind | Protects | Notes |
|------|----------|-------|
| `parameterise` | 78 | Exec array with no shell. Strongest fix |
| `allowlist` | all | Value must match a fixed set or a strict anchored regex with no metacharacters |
| `type-convert` | 78 | `Integer.parseInt`, `strtol` with error check, enum lookup |
| absolute path | 114, 426, 427 | Load or run by full path from a constant, never by bare name |

## Unsafe Shapes

1. **Concatenate then execute.** `cmd = base + data; exec(cmd)`. Flow patterns: all,
   from `direct` to `cross-file` and `via-container`.
2. **Shell wrapper around an array exec.** `execl("/bin/sh","sh","-c",data)`. The array
   form is safe only without a shell. Patterns: `direct`, `cross-function`.
3. **Search path control.** Env var or config sets `PATH` or library dirs, then a bare
   name is executed or loaded. Patterns: `via-global`, `via-config`.

## Safe Shapes

- goodG2B: the same sink with a literal or an allowlisted value.
- goodB2G: exec array without a shell, with a fixed program.
- Juliet CWE-78 has no B2G form. Treat any shell sink fed by untrusted data as bad unless
  an allowlist dominates it. Quoting helpers (`shlex.quote`) are weak: say so if one is
  the only guard.

## False Positive Traps

- The sink argument is a constant on every reaching path (goodG2B).
- The value went through `parseInt` or an enum lookup that rejects everything else.
- `ProcessBuilder(list)` with a fixed program and data as one argument is not shell
  injection, but check the program does not itself interpret the argument (`find -exec`,
  `git --upload-pack`, `ssh` options). That is argument injection (CWE-88).
