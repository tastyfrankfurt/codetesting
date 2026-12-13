# Memory Lifetime

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Using memory in the wrong state: use after free (CWE-416), double free (415), memory
leak (401), uninitialised use (457, 665, 824), NULL dereference (476, 690 unchecked
return then deref), freeing memory not on the heap (590), freeing a pointer not at the
start of its buffer (761), mismatched allocate and release (762), returning a pointer to
a stack variable (562), assigning a fixed address (587), access of a child of a
non-structure pointer (588), type confusion and bad casts (843, 704), pointers built from
untrusted values (822, 823), expired pointers (825) and reliance on undefined behaviour (758). Mostly C and C++. In managed
languages the matching issues are NULL dereference, resource leaks (resource-and-errors
family) and use of disposed objects.

## Sources

Lifetime flaws are usually not driven by external input. The "source" is a state change:
- `free-or-release` call, `delete`, `close`, end of a scope, a container that reallocates.
- An allocation that can fail and return NULL (`malloc`, `realloc`, `fopen`, `getenv`).
- A declaration with no initialiser.
Juliet's `connect_socket` style input appears only where data picks a path, for example
which buffer to free.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `release.md` | 401, 415, 416, 590, 761, 762, 763, 825 | free-or-release, deref | Use after free, double free, bad and mismatched frees, leaks |
| `null-and-init.md` | 476, 690, 457, 665, 824 | deref | NULL dereference and uninitialised use |
| `scope-and-type.md` | 562, 587, 588, 704, 758, 822, 823, 843 | deref, pointer-cast | Stack addresses, fixed and untrusted addresses, casts and type confusion |

## Rules across sub-files

- Smart pointers and garbage collection remove most of this family. Look for raw
  escapes (`get()`, `release()`, JNI, `unsafe`, `ctypes`, `Marshal`).

## Juliet Cases Studied

CWE416_Use_After_Free, CWE415_Double_Free (including `operator_equals` class-based
cases), CWE401_Memory_Leak, CWE457_Use_of_Uninitialized_Variable, CWE476_NULL_Pointer_
Dereference (C and Java), CWE690_NULL_Deref_From_Return, CWE590_Free_Memory_Not_on_Heap,
CWE761_Free_Pointer_Not_at_Start_of_Buffer, CWE762_Mismatched_Memory_Management_Routines,
CWE562_Return_of_Stack_Variable_Address, CWE587_Assignment_of_Fixed_Address_to_Pointer,
CWE588_Attempt_to_Access_Child_of_Non_Structure_Pointer, CWE843_Type_Confusion.
