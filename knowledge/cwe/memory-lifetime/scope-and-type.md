# Memory Lifetime: Scope and Type

Part of `index.md`. CWE-562 returning a stack address, 587 fixed address, 588 child of
a non-structure pointer, 843 type confusion.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `deref` of dead scope | Using a pointer to a local after the function returns |
| `deref` of wrong type | Casting a pointer to an unrelated struct or class, then reading members |

## Sanitisers

| Kind | Required form |
|------|---------------|
| heap or static storage | Return heap memory, a static, or a value copy |
| checked cast | `dynamic_cast` with a NULL check, tagged unions with a tag check |

## Unsafe Shapes

1. **Return of a local's address.** `char buf[10]; return buf;`.
2. **Fixed address.** `int *p = (int *)0x1234;` outside embedded code that documents it.
3. **Type confusion.** `static_cast` or C cast between unrelated types, union read of
   the wrong member, `void *` reinterpretation.

## Safe Shapes

- goodB2G: storage outlives the use; casts are checked against the real type.

## False Positive Traps

- Memory-mapped register addresses in embedded code are intentional. Note, do not report.
- Returning a pointer to a `static` local is not CWE-562.
