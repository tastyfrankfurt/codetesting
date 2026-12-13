# Memory Lifetime

## Scope

Using memory in the wrong state: use after free (CWE-416), double free (415), memory
leak (401), uninitialised use (457, 665, 824), NULL dereference (476, 690 unchecked
return then deref), freeing memory not on the heap (590), freeing a pointer not at the
start of its buffer (761), mismatched allocate and release (762), returning a pointer to
a stack variable (562), assigning a fixed address (587), access of a child of a
non-structure pointer (588), and type confusion (843). Mostly C and C++. In managed
languages the matching issues are NULL dereference, resource leaks (see
`resource-and-errors.md` when written) and use of disposed objects.

## Sources

Lifetime flaws are usually not driven by external input. The "source" is a state change:
- `free-or-release` call, `delete`, `close`, end of a scope, a container that reallocates.
- An allocation that can fail and return NULL (`malloc`, `realloc`, `fopen`, `getenv`).
- A declaration with no initialiser.
Juliet's `connect_socket` style input appears only where data picks a path, for example
which buffer to free.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `deref` | `*p`, `p->field`, `p[i]`, method call on a reference |
| `free-or-release` | second `free(p)`, `delete` on `new[]` memory, `free` on stack, global or `alloca` memory, `free(p + n)` |
| read of uninitialised | using a variable or struct member before any write on some path |
| leak point | last reference to heap memory goes out of scope, is overwritten, or the function returns without release |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `null-check` | `if (p == NULL) { handle; }` after every call that can return NULL, before deref |
| reset after free | `free(p); p = NULL;` and no aliases kept |
| matching release | `malloc` with `free`, `new` with `delete`, `new[]` with `delete[]`, `fopen` with `fclose` |
| initialise | Assign on every path before read, or zero the struct |
| ownership | One owner releases. RAII, `std::unique_ptr`, try-with-resources, `using`, `defer` |

## Unsafe Shapes

1. **Free then use.** `free(data); printLine(data);` or an alias freed in another
   function. Patterns: `direct`, `alias`, `cross-function`, `cross-file`, `via-container`.
2. **Free twice.** Same pointer freed on two paths, or once in a callee and again in the
   caller. Patterns: `cross-function`, `cross-file`, `implicit-call` (destructor and
   explicit delete, or a copy without a copy constructor).
3. **Mismatched release.** `new[]` then `delete`, `malloc` then `delete`, `new` then
   `free`. Patterns: `via-container`, `cross-file`.
4. **Free of non-heap memory.** `free` on a stack array, `alloca` result or static.
   Patterns: `via-opaque-type`, `alias`.
5. **Free in the middle.** Pointer advanced by a loop (`data++`) then freed.
6. **Unchecked NULL.** `p = malloc(n); p[0] = 0;` or `strcpy(getenv("X"), ...)`.
   Patterns: `direct`, `cross-function`.
7. **Uninitialised on one path.** Initialised in the `if` branch only. Patterns: all
   control-flow variants.
8. **Leak.** Allocation in a loop or error path without release, or pointer overwritten.
   Patterns: `direct`, `cross-function`.

## Safe Shapes

- goodG2B: the pointer is valid on every path (allocated, initialised or non-NULL) when
  it reaches the same sink.
- goodB2G: the sink side checks or does the right thing, for example it skips the second
  free, uses `delete[]`, checks for NULL, or does not use the pointer after release.
- Class-based good cases add a copy constructor and assignment operator that deep copy.

## False Positive Traps

- `free(NULL)` is a no-op. Double free on a pointer reset to NULL is safe.
- Ownership transfer: a callee that frees a pointer it was given on purpose is fine if
  the caller never touches it again.
- Static analysers report leaks at program exit. Leaks in `main` right before exit are
  `info` at most.
- A function documented and implemented to never return NULL needs no check, but verify
  the implementation, not the comment.
- Smart pointers and garbage collection remove most of this family. Look for raw
  escapes (`get()`, `release()`, JNI, `unsafe`).

## Juliet Cases Studied

CWE416_Use_After_Free, CWE415_Double_Free (including `operator_equals` class-based
cases), CWE401_Memory_Leak, CWE457_Use_of_Uninitialized_Variable, CWE476_NULL_Pointer_
Dereference (C and Java), CWE690_NULL_Deref_From_Return, CWE590_Free_Memory_Not_on_Heap,
CWE761_Free_Pointer_Not_at_Start_of_Buffer, CWE762_Mismatched_Memory_Management_Routines,
CWE562_Return_of_Stack_Variable_Address, CWE587_Assignment_of_Fixed_Address_to_Pointer,
CWE588_Attempt_to_Access_Child_of_Non_Structure_Pointer, CWE843_Type_Confusion.
