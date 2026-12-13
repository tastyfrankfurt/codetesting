# Access Control: Privileges

Part of `index.md`. CWE-250 execution with unnecessary privileges, 266 incorrect
privilege assignment, 269 improper privilege management, 271 privilege dropping errors,
272 least privilege violation, 273 improper check for dropped privileges, and 732
incorrect permission assignment for a critical resource.

## Sinks

| Language | Privilege and permission calls |
|----------|-------------------------------|
| C/C++ | `setuid`, `seteuid`, `setgid`, `setgroups`, `initgroups`, `ImpersonateLoggedOnUser`, `RevertToSelf`, `AdjustTokenPrivileges`, `CreateFile` or `RegCreateKeyEx` with a NULL DACL, `chmod(path, 0777)`, `umask(0)` |
| Java | `Files.setPosixFilePermissions` with world bits, `File.setWritable(true, false)`, `AccessController.doPrivileged` wrapping input-driven code, `SecurityManager` removal |
| C# | `WindowsIdentity.Impersonate`, `FileSecurity` with `Everyone` full control, `requestedExecutionLevel requireAdministrator` without need |
| Python | `os.setuid`, `os.chmod(p, 0o777)`, `os.umask(0)`, `subprocess` with `sudo`, Docker or service files running as root |
| JS/TS | `process.setuid`, `fs.chmod(p, 0o777)`, `fs.writeFile(p, d, { mode: 0o666 })` for secrets |
| Go | `syscall.Setuid` (unreliable across threads before Go 1.16), `os.Chmod(p, 0777)`, `os.WriteFile(p, d, 0666)` for secrets |
| Rust | `nix::unistd::setuid`, `fs::set_permissions` with `0o777`, `OpenOptions::mode(0o666)` |
| Config | `USER root` in a Dockerfile, `privileged: true`, `CAP_SYS_ADMIN`, systemd units without `User=` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Drop early, permanently | `setgroups`, then `setgid`, then `setuid` to an unprivileged id, in that order |
| Check every drop | Result of each call tested, and a failure aborts. Then confirm it cannot be regained |
| Narrow window | Privileged step isolated in a small helper; no input parsing while elevated |
| Tight modes | `0600` or `0640` for secrets and config; `umask` `077` or `027` |

## Unsafe Shapes

1. **Never dropped.** Juliet bad (272, 250): a privileged call, then the program keeps
   running elevated while it handles input. Pattern: `direct`.
2. **Drop unchecked.** Juliet bad (273): `setuid(getuid());` with no return check, then
   work continues as if dropped. Shared with `../resource-and-errors/return-values.md`
   as a return check; reported here because the effect is privilege.
3. **Wrong order.** `setuid` before `setgid` (the gid drop then fails) or no `setgroups`.
4. **Permissive resource.** Juliet bad (284, 266): `CreateFile` with a NULL security
   descriptor; real code `chmod 0777` on config or keys, world-writable directories.
5. **Container root.** Service or container runs as root with no need.

## Safe Shapes

- goodG2B: the program never held privilege.
- goodB2G: Juliet checks the drop result and stops on failure, or sets a restrictive
  descriptor; real code drops in the right order and checks each step.

## False Positive Traps

- `0755` on executables and `0644` on public files are normal.
- Root in a build stage of a multi-stage Dockerfile, with a non-root final stage, is fine.
- Setuid tools that must run elevated are fine when the elevated part is minimal.
