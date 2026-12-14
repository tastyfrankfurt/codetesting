# Memory Lifetime: NULL and Uninitialised Use

Part of `index.md`. CWE-476 and 690 NULL dereference, 457, 665 and 824 uninitialised use.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `deref` | `*p`, `p->field`, `p[i]`, method call on a reference that may be NULL |
| read of uninitialised | using a variable or struct member before any write on some path |

## Sanitisers

| Kind | Required form |
|------|---------------|
| `null-check` | `if (p == NULL) { handle; }` after every call that can return NULL, before deref |
| initialise | Assign on every path before read, or zero the struct |

## Unsafe Shapes

1. **Unchecked NULL.** `p = malloc(n); p[0] = 0;` or `strcpy(getenv("X"), ...)`.
   Patterns: `direct`, `cross-function`.
2. **Check after use.** `p->x = 1; if (p == NULL) return;`.
3. **Uninitialised on one path.** Initialised in the `if` branch only. Patterns: all
   control-flow variants.

## Safe Shapes

- goodG2B: the pointer is allocated, initialised or non-NULL on every path.
- goodB2G: a NULL check dominates the deref; the variable is set on every path.

## False Positive Traps

- A function documented and implemented to never return NULL needs no check, but verify
  the implementation, not the comment.
- `new` in standard C++ throws instead of returning NULL (unless `nothrow`).
- A wrapper that calls `exit` or `abort` when the allocation fails makes every caller
  safe. Read the wrapper before reporting its callers (CASTLE 476 clean cases).
- Report an unchecked allocation then dereference as CWE-476, the Top 25 base, and name
  the 690 chain in `cwe_name`. Scorers and tools match 476 far more often than 690.
