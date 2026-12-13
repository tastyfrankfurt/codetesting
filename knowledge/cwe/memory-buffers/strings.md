# Memory Buffers: Strings and Terminators

Part of `index.md`. CWE-170 missing terminator, 135 wide and narrow length mix-ups, 464
sentinel overwrite.

## Sinks

| Sink kind | C/C++ examples |
|-----------|----------------|
| string length | `strlen` or `%s` on data with no terminator, `wcslen` versus byte counts |
| `memory-copy` | `strncpy` that fills the buffer, `wcsncpy` sized in bytes |

## Sanitisers

| Kind | Required form |
|------|---------------|
| explicit terminator | `dest[sizeof(dest) - 1] = '\0'` after every bounded copy |
| consistent units | Lengths in characters for wide APIs, bytes for byte APIs, converted with `sizeof(wchar_t)` |

## Unsafe Shapes

1. **Unterminated string.** `strncpy` without adding `\0`, then `strlen` or `%s`.
2. **Unit mix-up.** `wcsncpy(dest, src, sizeof(dest))` copies twice the capacity.

## Safe Shapes

- goodB2G: every bounded copy is followed by an explicit terminator; wide copies use
  character counts.

## False Positive Traps

- `snprintf` always terminates when the size is above zero.
- `strlcpy` and `strcpy_s` terminate. Check the size argument is the destination's.
