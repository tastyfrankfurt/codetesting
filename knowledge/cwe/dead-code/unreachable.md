# Dead Code: Unreachable and Dormant Code

Part of `index.md`. CWE-561 dead code, 489 leftover debug code, and dormant dangerous
code (912 hidden functionality when it looks deliberate). Owned here; the malicious-code
family references this file for dormant code, and family hunters use it to decide good1.

## Sinks

| Kind | What to report |
|------|----------------|
| unreachable function | Defined, not exported, never called, not referenced by name, reflection, config or a framework |
| unreachable branch | Guard resolves to a fixed value, so one branch never runs |
| code after exit | Statements after `return`, `throw`, `exit`, `abort`, an infinite loop |
| debug path | Debug routes, consoles or switches left in shipped code (489) |

## Sanitisers

Not applicable. Instead, evidence that code is live:
- Exported symbol, public API, `main`, test entry points, plugin or framework hooks
  (annotations, decorators, route tables, `init` functions, `__attribute__((constructor))`).
- Name referenced in reflection, config, templates, build scripts or IPC handlers.
- Guard reads a build flag, env var or config value (reachable in another build).

## Unsafe Shapes

1. **Dormant dangerous branch.** Constant-false guard around a shell call, debug login
   or disabled check. A one-line change turns it on. Patterns: all `guarded-by-*`.
2. **Orphan functions.** Old handlers, test hooks or alternate auth paths left unwired.
   Check they are truly unreachable, including reflection and framework routing.
3. **Disabled by default, enabled remotely.** The guard reads a fetched value. That is
   live, and a malicious-code lead.

## Safe Shapes

- Juliet's good functions use reversed constant guards on purpose, so one branch is
  always dead. In a test suite or generated code that is expected. Note it and move on.
- Feature-flagged code that is off in this build but used in another.
- Defensive `default:` branches that log and fail closed.

## False Positive Traps

- Framework entry points look uncalled: servlets, Spring beans, JAX-RS, ASP.NET
  controllers, Express routes, Django views, Go `init`, C++ static constructors.
- Callbacks registered by address (`signal`, `atexit`, `qsort` comparators, vtables).
- Library code: public functions with no caller in the repo may be used by clients.
- Generated code and vendored dependencies: report once as a group, not per function.
- Debug-only code behind `#ifdef DEBUG` is live in debug builds. Say which build.
