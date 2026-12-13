# Resource and Errors

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Error paths and finite resources handled badly: unchecked or misread return values
(CWE-252, 253), swallowed, over-broad or uncaught exceptions (390, 391, 396, 397, 248,
755) and reachable assertions (617); exhaustion from input-sized allocations, loops,
recursion and regexes (400, 770, 789, 606, 674, 834, 835, 1333); handles and other
non-memory resources not released (404, 459, 772, 775); and lock misuse (667, 764, 765,
832, 833, 366, 364). Raw heap leaks (401) are owned by memory-lifetime.

## Sources

Two kinds of finding:
- **Taint-driven** (400, 770, 789, 606, 674, 834, 1333): an untrusted size, count, depth,
  loop bound or regex input. Sources as in `knowledge/juliet/source-sink-kinds.md`;
  `boundary-value` counts for 789 and 606.
- **Structural** (252, 253, 390 to 397, 404, 459, 667 to 833): no source at all. The
  finding is a call whose result or resource is mishandled. These arrive as lone nodes
  or from the step 5 sweep, not as flows.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `return-values.md` | 252, 253 | none | Ignored and misread results of calls that can fail |
| `exceptions.md` | 390, 391, 396, 397, 248, 755, 617 | none | Swallowed, generic and uncaught exceptions; fail-open handlers; assertions |
| `exhaustion.md` | 400, 770, 789, 606, 674, 834, 835, 1333 | allocation | Allocation, loops, recursion and regexes sized by input |
| `handles.md` | 404, 459, 772, 775 | free-or-release | Files, sockets, connections and temp files not released on every path |
| `locks.md` | 667, 764, 765, 832, 833, 366, 364 | lock-or-thread | Lock pairing, ordering, double lock and unlock, unsynchronised shared data |
| `../memory-lifetime/release.md` | 401 | free-or-release | Heap memory leaks. Owned by memory-lifetime |
| `../numeric/size-arithmetic.md` | 680 | allocation | Sizes that overflow before allocation. Owned by numeric |

## Rules across sub-files

- **Fail closed first.** A swallowed error or unchecked result around authentication,
  authorisation, crypto, privilege drop or input validation is the worst case in this
  family. Read those sites before any other.
- State the effect. A finding says what the mishandled error or resource lets an
  attacker do (skip a check, crash a service, exhaust memory) or it is rated `info`.
- A fixed, small size or count is never exhaustion. Report only sizes that input reaches.

## Juliet Cases Studied

CWE252_Unchecked_Return_Value (C: `fgets`, `fputs`, `fread`, `fwrite`, `putc`, `puts`,
`remove`, `rename`, `scanf`, `snprintf` and friends; Java: `File.delete`, `mkdirs`,
`renameTo`), CWE253_Incorrect_Check_of_Function_Return_Value (C: checks against the
wrong value), CWE390_Error_Without_Action, CWE391_Unchecked_Error_Condition,
CWE396_Catch_Generic_Exception, CWE397_Throw_Generic_Exception, CWE248_Uncaught_
Exception (J), CWE617_Reachable_Assertion, CWE400_Resource_Exhaustion (C and J:
`connect_socket`, `fgets`, `listen_socket` counts into `sleep` and loop bounds),
CWE789_Uncontrolled_Mem_Alloc, CWE606_Unchecked_Loop_Condition, CWE674_Uncontrolled_
Recursion, CWE835_Infinite_Loop, CWE404_Improper_Resource_Shutdown (C: `fopen` closed
with the wrong function), CWE459_Incomplete_Cleanup, CWE772_Missing_Release_of_Resource,
CWE775_Missing_Release_of_File_Descriptor, CWE667_Improper_Locking, CWE764_Multiple_
Locks, CWE765_Multiple_Unlocks, CWE832_Unlock_of_Resource_That_is_Not_Locked,
CWE833_Deadlock (J), CWE366_Race_Condition_Within_Thread, CWE364_Signal_Handler_Race_
Condition. CWE-755, 770, 834 and 1333 come from CWE guidance. Read as text for shape only.
