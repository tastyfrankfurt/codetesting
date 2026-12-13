# Resource and Errors: Exhaustion

Part of `index.md`. CWE-400 uncontrolled resource consumption, 770 allocation without
limits, 789 memory allocation with an excessive size, 606 unchecked input for a loop
condition, 674 uncontrolled recursion, 834 excessive iteration, 835 infinite loop, 1333
regular expression with catastrophic backtracking. Sizes that overflow before allocation
are owned by `../numeric/size-arithmetic.md`.

## Sinks

| Language | Allocation, loop and parse sinks |
|----------|----------------------------------|
| C/C++ | `malloc(n)`, `new T[n]`, `alloca(n)`, `std::vector::reserve(n)`, `for (i < n)`, `sleep(n)`, recursive parsers |
| Java | `new byte[n]`, `ArrayList(n)`, `Thread.sleep(n)`, `ByteBuffer.allocate(n)`, `Pattern.compile` on nested quantifiers, unbounded `readLine`, `ZipInputStream` without size limits |
| C# | `new byte[n]`, `Stream.CopyTo` without a cap, `Regex` without a timeout, `JsonSerializer` without `MaxDepth`, `Task.Delay(n)` |
| Python | `bytearray(n)`, `[0] * n`, `range(n)`, `time.sleep(n)`, `re` on nested quantifiers, `request.get_data()` with no `MAX_CONTENT_LENGTH`, `json.loads` of deep input, `zipfile.extractall` |
| JS/TS | `Buffer.alloc(n)`, `new Array(n)`, `body-parser` with a raised `limit`, `RegExp` on input (single thread, one bad regex stalls the server), `JSON.parse` of huge bodies |
| Go | `make([]byte, n)`, `io.ReadAll(r.Body)` without `MaxBytesReader`, `regexp` is linear (RE2) so 1333 does not apply, `time.Sleep(d)` from input |
| Rust | `Vec::with_capacity(n)`, `vec![0; n]`, `read_to_end` without `take`, `serde_json` recursion on deep input (limit on by default), `regex` crate is linear; `fancy_regex` is not |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Upper bound | `n` checked against a fixed maximum before the allocation, loop or sleep |
| Stream limits | Request body caps, `MaxBytesReader`, `take(limit)`, decompression ratio and entry count limits |
| Depth limits | Recursion depth counter, parser `MaxDepth` |
| Safe regex | Linear-time engine (RE2, Go `regexp`, Rust `regex`) or a match timeout; no nested quantifiers on input |
| Rate and pool limits | Per-client rate limits, bounded queues and worker pools |

## Unsafe Shapes

1. **Allocate by input.** Juliet bad (789): `malloc(data)` where `data` came from a
   socket, with only a `> 0` check. Patterns: all.
2. **Loop or sleep by input.** Juliet bad (400, 606): `for (i = 0; i < count; i++)` or
   `sleep(count)` with `count` from input. Juliet good adds `count > 0 && count <= 20`.
3. **Recursion by input.** Juliet bad (674): recursion depth taken from input; real code
   is recursive descent over nested JSON, XML or archives.
4. **Infinite loop.** Juliet bad (835): a loop whose exit condition can never become true.
5. **Decompression bomb.** Archive or compressed body inflated with no size limit.
6. **ReDoS.** `(a+)+$`, `(.*a){n}` and similar patterns applied to input in a
   backtracking engine.

## Safe Shapes

- goodG2B: a fixed size or count (Juliet uses a small literal).
- goodB2G: an upper and lower bound check before the sink, or a framework limit.

## False Positive Traps

- Only the upper bound matters for exhaustion. A lower-bound check alone is not a guard.
- Allocation sized by a file the operator controls is not remote exhaustion.
- Framework-wide limits (web server body size) may sit outside the repository. Say so.
