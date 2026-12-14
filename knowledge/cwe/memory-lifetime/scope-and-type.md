# Memory Lifetime: Scope and Type

Part of `index.md`. CWE-562 returning a stack address, 587 fixed address, 588 child of
a non-structure pointer, 843 type confusion, 704 bad type conversion, 822 untrusted
pointer dereference, 823 untrusted pointer offset, 758 reliance on undefined behaviour.

## Sinks

| Sink kind | Examples |
|-----------|----------|
| `deref` of dead scope | Using a pointer to a local after the function returns |
| `deref` of wrong type | Casting a pointer to an unrelated struct or class, then reading members |
| `pointer-cast` | `(int *)char_buf`, `(T *)int_value`, `&float_var` passed where `int *` is expected |
| `deref` of a made-up address | A pointer built from an integer read from input, a file, the environment or a socket |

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
4. **Wrong pointee type (CASTLE 843).** `printNum(&b)` where `b` is `float` and the
   parameter is `int *`; a `char buf[8]` read through `(int *)buf`. Report 843 even when
   the visible symptom is a read of unset bytes (457): the cast is the root cause.
5. **Untrusted pointer (CASTLE 822, 823).** `ptr = input;` after `scanf("%d", &input)`,
   `(int *)strtoul(getenv("PTR"), 0, 16)`, an address or offset read from a file or socket
   and then dereferenced. The attacker picks what memory is read or written.
6. **Undefined behaviour relied on (758).** Strict-aliasing violations, shifting by the
   width of the type, reading an inactive union member in C++. Report only where the
   result decides something; otherwise `info`.

## Safe Shapes

- goodB2G: storage outlives the use; casts are checked against the real type.

## False Positive Traps

- Memory-mapped register addresses in embedded code are intentional. Note, do not report.
- Returning a pointer to a `static` local is not CWE-562.
- Passing a `float` by value to an `int` parameter converts the value. That is a numeric
  question (681), not type confusion. Only pointers and unions reinterpret bytes.
- `char *` and `unsigned char *` views of any object are allowed by C. Report them only if
  the length used with the view is wrong (memory-buffers).
- Integer-to-pointer casts that only carry an id through `void *` (thread arguments,
  callback user data) and are cast back to the same integer type are fine.
