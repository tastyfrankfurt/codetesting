# Dead Code and Quality Signals

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Code that cannot run, has no effect, or misleads the reader about what runs: dead code
(CWE-561), unused variable or assignment (563), expression always false (570) or always
true (571), poor code quality indicators (398), missing default case (478), assignment
instead of comparison (481), comparison instead of assignment (482), block delimitation
errors (483), omitted break (484), wrong operator (480), `sizeof` on a pointer (467),
pointer scaling errors (468), pointer subtraction across buffers (469), and leftover
debug code (489). Most are `info` severity. They matter for security because dead
branches hide dormant flaws and backdoors, and because always-true or always-false
guards can disable a check.

## Sources

No taint. Start from:
- The data-flow map's `unreached` list and `entry_points`.
- Guards resolved by `knowledge/juliet/control-flow-patterns.md`.
- Juliet itself marks incidental dead code with `INCIDENTAL: CWE 561`, which shows how
  common constant guards make dead branches. Treat every constant guard as a candidate.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `unreachable.md` | 561, 489, 912 | none | Uncalled functions, dead branches, code after exit, dormant dangerous code. Shared with malicious-code |
| `logic-errors.md` | 563, 570, 571, 398, 478, 480, 481, 482, 483, 484, 628, 683, 685, 686, 687, 688 | none | Always-true or false checks, operator slips, fall-through, no-effect code, wrong arguments to a call |
| `pointer-quality.md` | 467, 468, 469 | memory-copy | `sizeof` on pointers, pointer scaling and subtraction. Shared with memory-buffers |

## Juliet Cases Studied

CWE561_Dead_Code, CWE563_Unused_Variable, CWE570_Expression_Always_False, CWE571_
Expression_Always_True, CWE398_Poor_Code_Quality, CWE478_Missing_Default_Case_in_Switch,
CWE480_Use_of_Incorrect_Operator, CWE481_Assigning_Instead_of_Comparing, CWE482_
Comparing_Instead_of_Assigning, CWE483_Incorrect_Block_Delimitation, CWE484_Omitted_
Break_Statement_in_Switch, CWE467_Use_of_sizeof_on_Pointer_Type, CWE468_Incorrect_
Pointer_Scaling, CWE469_Use_of_Pointer_Subtraction_to_Determine_Size. Also the
`INCIDENTAL: CWE 561` markers across all flow variants 02 to 18. CWE-489 and 912 have no
Juliet cases.
