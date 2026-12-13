# Dead Code and Quality Signals

## Scope

Code that cannot run, has no effect, or misleads the reader about what runs: dead code
(CWE-561), unused variable or assignment (563), expression always false (570) or always
true (571), poor code quality indicators (398), missing default case (478), assignment
instead of comparison (481), comparison instead of assignment (482), block delimitation
errors (483), omitted break (484), wrong operator (480), `sizeof` on a pointer (467),
pointer scaling errors (468) and pointer subtraction across buffers (469). Most are
`info` severity. They matter for security because dead branches hide dormant flaws and
backdoors, and because always-true or always-false guards can disable a check.

## Sources

No taint. Start from:
- The data-flow map's `unreached` list and `entry_points`.
- Guards resolved by `knowledge/juliet/control-flow-patterns.md`.
- Juliet itself marks incidental dead code with `INCIDENTAL: CWE 561`, which shows how
  common constant guards make dead branches. Treat every constant guard as a candidate.

## Sinks

| Kind | What to report |
|------|----------------|
| unreachable function | Defined, not exported, never called, not referenced by name, reflection, config or a framework |
| unreachable branch | Guard resolves to a fixed value, so one branch never runs |
| code after exit | Statements after `return`, `throw`, `exit`, `abort`, an infinite loop |
| no-effect statement | Result discarded, value assigned and never read, `x == 1;` as a statement |
| check that cannot fail | Validation whose condition is always true, so it never rejects |

## Sanitisers

Not applicable. Instead, evidence that code is live:
- Exported symbol, public API, `main`, test entry points, plugin or framework hooks
  (annotations, decorators, route tables, `init` functions, `__attribute__((constructor))`).
- Name referenced in reflection, config, templates, build scripts or IPC handlers.
- Guard reads a build flag, env var or config value (reachable in another build).

## Unsafe Shapes

1. **Dormant dangerous branch.** Constant-false guard around a shell call, debug login
   or disabled check. Report as `info` here and hand to `malicious-code` if it looks
   deliberate. Patterns: all `guarded-by-*`.
2. **Always-true check.** `if (len >= 0)` on an unsigned type, `if (p != NULL)` after a
   deref. The check gives no protection. Overlaps the family whose sanitiser it fakes.
3. **Assignment in a condition.** `if (isAdmin = true)` makes the branch always run
   (CWE-481). Patterns: `direct`.
4. **Missing break or default.** Fall-through that runs privileged code for a second case.
5. **Orphan functions.** Old handlers, test hooks or alternate auth paths left unwired.
   Check they are truly unreachable, including reflection and framework routing.
6. **sizeof pointer.** `malloc(sizeof(p))` or `memset(p, 0, sizeof(p))` on a pointer
   sizes 4 or 8 bytes. Hand to `memory-buffers.md` if a copy uses it.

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

## Juliet Cases Studied

CWE561_Dead_Code, CWE563_Unused_Variable, CWE570_Expression_Always_False, CWE571_
Expression_Always_True, CWE398_Poor_Code_Quality, CWE478_Missing_Default_Case_in_Switch,
CWE480_Use_of_Incorrect_Operator, CWE481_Assigning_Instead_of_Comparing, CWE482_
Comparing_Instead_of_Assigning, CWE483_Incorrect_Block_Delimitation, CWE484_Omitted_
Break_Statement_in_Switch, CWE467_Use_of_sizeof_on_Pointer_Type, CWE468_Incorrect_
Pointer_Scaling, CWE469_Use_of_Pointer_Subtraction_to_Determine_Size. Also the
`INCIDENTAL: CWE 561` markers across all flow variants 02 to 18.
