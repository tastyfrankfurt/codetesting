# Information Exposure: Secrets Left in Memory

Part of `index.md`. CWE-226 sensitive data not cleared before release, 244 heap
inspection (`realloc` leaves the old copy), 14 compiler removes the clearing code, and
591 secrets in memory that can be swapped to disk. Mostly C and C++, with notes for
managed languages.

## Sinks

| Language | Release points that leave a copy | Clearing that survives optimisation |
|----------|----------------------------------|-------------------------------------|
| C/C++ | `free`, `delete`, `realloc` (old block freed uncleared), stack buffer going out of scope, `memset` right before `free` | `explicit_bzero`, `memset_s`, `SecureZeroMemory`, `OPENSSL_cleanse`, `sodium_memzero`; `mlock` or `VirtualLock` for 591 |
| Java | `String` holding a password (immutable, interned, cannot be cleared) | `char[]` then `Arrays.fill(pw, '\0')`; `PasswordCallback.clearPassword` |
| C# | `string` passwords | `SecureString` (legacy), `CryptographicOperations.ZeroMemory` on `byte[]` or `Span<byte>` |
| Python | `str` and `bytes` are immutable; copies are everywhere | `bytearray` cleared in place; accept the limit and say so |
| JS/TS | Strings immutable, garbage collected | `Buffer.fill(0)` on Node `Buffer`s holding keys |
| Go | Strings immutable; slices may be copied by `append` | Zero the `[]byte` after use; `memguard` for locked pages |
| Rust | `Vec` reallocation leaves old copies; `Drop` not run on `mem::forget` | `zeroize` crate (`Zeroizing<T>`, `#[derive(Zeroize)]`), `secrecy::Secret`, `memsec::mlock` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Clear before release | Overwrite with a function the compiler may not remove, then free |
| Clear before grow | Allocate new, copy, clear old, free old; never `realloc` a secret buffer |
| Lock pages | `mlock`, `VirtualLock` for keys and passwords held for a long time (591) |
| Short lifetime | Keep secrets in one buffer for the shortest time; do not convert to immutable strings |

## Unsafe Shapes

1. **Free without clear.** Juliet bad (226): a password buffer read with `fgets` is used
   with `LogonUserA` then `free`d. Pattern: `direct`.
2. **realloc a secret.** Juliet bad (244): `realloc(password, n)` leaves the old block
   with the password on the heap.
3. **Dead store clear.** Juliet bad (14): `memset(password, 0, len); free(password);`;
   optimisers drop the `memset`. Use a guaranteed clearing call.
4. **Swappable secret.** Juliet bad (591): a key in ordinary memory; good calls
   `VirtualLock` or `mlock` first.
5. **Secret to immutable string.** Java `new String(passwordChars)`, Python `.decode()`:
   copies that cannot be cleared. `low` unless the process memory is exposed.

## Safe Shapes

- goodG2B: the buffer never held a secret.
- goodB2G: Juliet calls `SecureZeroMemory` or a volatile-safe clear before `free`, or
  allocates, copies and clears instead of `realloc`.

## False Positive Traps

- In managed languages these are defence in depth: rate `low` or `info` unless the
  threat model includes memory dumps, core files or shared hosts.
- Short-lived CLI tools that exit right after use are `info`.
- Cleared buffers in `#ifdef` branches that are not compiled: read the build flags.
