# Code-level harnesses

For a function that parses, matches or copies attacker data (regex validators,
deserialisers, file-path builders, buffer code), a coverage-guided fuzzer finds more than
HTTP payloads. Write one harness per function under
`stages/04-triage/output/fuzz/harnesses/<engine>/`, importing the target function from
`targets/<project>/`. Build and run them only inside the sandbox (`rules/sandbox.md`).

## Choosing the engine

| Language | Engine | Run |
|----------|--------|-----|
| Python | Atheris | `python3 fuzz_x.py -max_total_time=300` |
| JavaScript, TypeScript | Jazzer.js | `npx jazzer fuzz_x.js -- -max_total_time=300` |
| Java, Kotlin | Jazzer | `jazzer --cp=app.jar --target_class=FuzzX -max_total_time=300` |
| Go | native fuzzing | `go test -fuzz=FuzzX -fuzztime=300s` |
| Rust | cargo-fuzz | `cargo fuzz run fuzz_x -- -max_total_time=300` |
| C, C++ | libFuzzer with ASan and UBSan | `clang -g -fsanitize=fuzzer,address,undefined ...` |
| C# | SharpFuzz | `sharpfuzz app.dll` then `libfuzzer-dotnet` |

## Shape every harness follows

1. Take bytes from the engine, decode to the type the function takes.
2. Call the target function the way the handler does, with the same options.
3. Turn the hypothesis into an assertion: a time budget for ReDoS, a path that must stay
   under the base directory for traversal, no unexpected class instantiated for
   deserialisation. Crashes and sanitizer reports need no assertion.
4. Swallow the errors the function is meant to throw on bad input, nothing else.

## Templates

Python (Atheris), a regex validator hypothesised as ReDoS:

```python
import atheris, sys, time
with atheris.instrument_imports():
    from app.validators import is_valid_email   # the function under test
def test_one(data):
    text = atheris.FuzzedDataProvider(data).ConsumeUnicodeNoSurrogates(4096)
    start = time.monotonic()
    is_valid_email(text)
    assert time.monotonic() - start < 0.5, "slow match: possible ReDoS"
atheris.Setup(sys.argv, test_one)
atheris.Fuzz()
```

JavaScript (Jazzer.js), a path builder hypothesised as traversal:

```js
const path = require("path");
const { resolveUpload } = require("../../../targets/app/lib/files");
module.exports.fuzz = (data) => {
  const out = resolveUpload("/srv/uploads", data.toString("utf8"));
  if (!path.resolve(out).startsWith("/srv/uploads/")) throw new Error("escaped base dir: " + out);
};
```

Java (Jazzer), a deserialiser:

```java
import com.code_intelligence.jazzer.api.FuzzedDataProvider;
public class FuzzImport {
  public static void fuzzerTestOneInput(FuzzedDataProvider data) {
    try { app.Importer.read(data.consumeRemainingAsBytes()); }
    catch (app.ImportException expected) { }
  }
}
```

Jazzer's built-in sanitizers already report deserialisation gadgets, command and SQL
injection, SSRF and path traversal, so a plain call is often enough.

Go, a parser:

```go
func FuzzParseHeader(f *testing.F) {
    f.Add([]byte("a=b; c=d"))
    f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseHeader(b) })
}
```

C (libFuzzer), a copy into a fixed buffer:

```c
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_record((const char *)data, size);   /* ASan reports the overflow */
    return 0;
}
```

## Results

A crash or failed assertion is a `reproduced` verdict for the hypothesis the harness was
written for: save the crashing input next to the harness and cite it in `fuzz_witness`
(`rules/verdicts.md`). Minimise it first (`-minimize_crash=1`, `go test -run`).
