# Access Control

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Missing or broken decisions about who may do what. Missing authentication or
authorisation on an entry point (CWE-306, 862, 863, 284, 285), record access by a key the user controls (639, 566), and
privilege handling: running with more privilege than needed, failing to drop it, or not
checking the drop (250, 266, 269, 271, 272, 273, 732). Hard-coded bypass credentials are
owned by malicious-code and referenced here. How authentication itself works
(login, sessions, tokens, 620) is auth-and-secrets; this family owns missing checks.

## Sources

- **Structural**: most findings here have no taint source. The question is whether a
  check dominates an action. Start from the map's `entry_points` list.
- **Taint-driven**: a record id, role, user id, tenant id or price taken from the
  request (`http-input`, cookies, JWT claims that are not verified) and used to choose
  whose data is read or changed (639, 566).
Juliet's good source for 566 is a key derived from the session, not the request.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `routes.md` | 284, 285, 306, 862, 863 | none | Entry points missing an authn or authz check; checks in the wrong place |
| `objects.md` | 639, 566 | sql-query | Records chosen by a request key with no ownership or tenant check (IDOR) |
| `privileges.md` | 250, 266, 269, 271, 272, 273, 732 | os-command, file-path | Excess privilege, missing or unchecked drops, permissive file modes |
| `../malicious-code/backdoors.md` | 510 | credential-use | Magic users and tokens that skip checks. Owned by malicious-code |

## Rules across sub-files

- **Compare siblings.** List every entry point. A route lacking the decorator,
  middleware or check its neighbours have is the strongest signal in this family.
- **Dominate the action.** A check counts only if it runs before the action on every
  path, including alternate methods (`HEAD`, `OPTIONS`), content types and error paths.
- **Server-side only.** Hiding a button, a client-side route guard or a field the
  client could edit is never a guard.
- Every finding names the action, who can reach it, and which sibling has the check.

## Juliet Cases Studied

CWE566_Authorization_Bypass_Through_SQL_Primary (Java: record id from `getParameter`
into `SELECT ... WHERE id=?` with no owner check; good binds the session user too),
CWE284_Improper_Access_Control (C: `CreateFile`, `RegCreateKeyEx` and similar with a
NULL or permissive security descriptor), CWE250_Execution_with_Unnecessary_Privileges
(C: privileged call made while elevated), CWE266_Incorrect_Privilege_Assignment, CWE272_
Least_Privilege_Violation (C: privilege not dropped after use), CWE273_Improper_Check_
for_Dropped_Privileges (C: `setuid` result unchecked). CWE-285, 306, 639, 862, 863, 269, 271 and 732 come from CWE guidance; web route
patterns come from framework documentation. Read as text for shape only.
