# Deserialization: Native Formats

Part of `index.md`. CWE-502 for formats that rebuild arbitrary objects and can run code
while doing it: constructors, magic methods, `readObject`, `__reduce__`, `_load`.

## Sinks

| Language | Unsafe decoders | Data-only alternative |
|----------|-----------------|-----------------------|
| Java | `ObjectInputStream.readObject`, `readUnshared`, `XMLDecoder.readObject`, XStream `fromXML` without a type allowlist, Kryo with registration off, Hessian, RMI and JMX endpoints | JSON to plain DTOs; `ObjectInputFilter` (JEP 290) allowlist where serialization must stay |
| C# | `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, `ViewState` with MAC off | `System.Text.Json`, `DataContractSerializer` with known types |
| Python | `pickle.load(s)`, `cPickle`, `dill`, `joblib.load`, `torch.load` without `weights_only=True`, `numpy.load(allow_pickle=True)`, `shelve`, `marshal.loads`, `jsonpickle.decode` | `json`, `msgpack` without ext hooks, `safetensors` for model weights |
| JS/TS | `node-serialize` `unserialize`, `funcster`, `serialize-javascript` output fed to `eval`, `vm` on payloads | `JSON.parse` into plain objects (watch `__proto__`, see `binding.md`) |
| Go | `encoding/gob` is data-only (no code on decode) but can still exhaust memory; no common native code-exec format | `encoding/json` into typed structs |
| C/C++ | Boost.Serialization of polymorphic pointers, custom `memcpy` into structs with function pointers or vtables | Schema formats (Protocol Buffers, FlatBuffers) with bounds checks |
| Rust | `serde` is data-only into typed structs; `bincode` of untrusted input can exhaust memory without limits; `unsafe` transmute of bytes | `serde` with size limits (`bincode::DefaultOptions::with_limit`) |
| Ruby, PHP | `Marshal.load`, `YAML.load` (Psych < 4), PHP `unserialize`, `phar://` wrappers | `JSON.parse`, `YAML.safe_load`, `json_decode` |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Data-only format | Replace with JSON or a schema format into fixed types. Strongest |
| Type allowlist | `ObjectInputFilter` allowlist, `SerializationBinder` with known types, `pickle.Unpickler.find_class` override returning only allowed classes |
| Authenticated envelope | HMAC or signature verified with a server key before decoding |

Blocklists of known gadget classes are weak: new gadgets appear. Say so if that is the
only guard.

## Unsafe Shapes

1. **Request to decoder.** `pickle.loads(base64.b64decode(request.cookies["s"]))`,
   `new ObjectInputStream(req.getInputStream()).readObject()`. Patterns: all.
2. **Stored then decoded.** Cache, queue or DB blob written by one component and
   decoded by another. Pattern: `via-storage`. Name who can write the store.
3. **Model and data files.** `torch.load`, `joblib.load` or `numpy.load` on uploaded or
   downloaded files. Coordinate with external-calls for downloads.
4. **Check after decode.** The signature or type check runs on the object after
   `readObject` returned; the gadget already ran.

## Safe Shapes

- goodG2B: the bytes come from a file shipped with the program or a store only the
  program writes.
- goodB2G: a type allowlist filter or a verified signature runs before the decoder; or
  the format is replaced with JSON into plain types.

## False Positive Traps

- Go `gob`, Rust `serde` and `encoding/json` do not run code on decode; report only
  exhaustion (see `../resource-and-errors/exhaustion.md`) or binding issues.
- Local caches in a directory only the service user can write are goodG2B; say so.
