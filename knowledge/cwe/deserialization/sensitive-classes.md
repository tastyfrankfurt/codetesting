# Deserialization: Sensitive Classes

Part of `index.md`. CWE-499 serializable class containing sensitive data and 498
cloneable class containing sensitive information. The class itself, not a flow, is the
finding: anyone who can obtain or copy an instance can read the secret.

## Sinks

| Language | Shapes |
|----------|--------|
| Java | `class Creds implements Serializable` with a `password` field not marked `transient`; `class Key implements Cloneable` with a public or inherited `clone()` |
| C# | `[Serializable]` or `[DataContract]` on a class with secret fields and no `[NonSerialized]` or `[IgnoreDataMember]`; `ICloneable` copying secrets |
| Python | Classes holding secrets that pickle by default (no `__getstate__` or `__reduce__` that drops them); `copy.copy` copying them |
| JS/TS | Objects with secrets passed to `JSON.stringify`, `structuredClone` or `postMessage` |
| Go | Exported secret fields on structs passed to `json.Marshal` or `gob` |
| C/C++ | Structs with secrets copied by default copy constructors or written whole to disk |
| Rust | `#[derive(Serialize, Clone)]` on types holding secrets; `secrecy::Secret` does neither by default |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Exclude the field | `transient`, `[NonSerialized]`, `json:"-"`, `#[serde(skip)]`, `__getstate__` that drops it |
| Refuse the operation | `writeObject` and `readObject` that throw; `clone()` that throws `CloneNotSupportedException`; `final` class |
| Wrapper type | Secret held in a type that does not serialise or clone (`secrecy::Secret`, `SecretStr`) |

## Unsafe Shapes

1. **Serializable secret.** Juliet bad (499): a class with a password field implements
   `Serializable` with no `transient` and no throwing `writeObject`. Pattern: `direct`.
2. **Cloneable secret.** Juliet bad (498): a class with sensitive fields implements
   `Cloneable` and inherits or exposes `clone()`.
3. **Session objects.** User or credential objects placed in a servlet or distributed
   session, which the container serialises to disk or the network.

## Safe Shapes

- goodG2B: the class holds no sensitive data.
- goodB2G: Juliet marks the field `transient` or overrides `writeObject` and `clone` to
  throw; real code uses a wrapper type.

## False Positive Traps

- Classes that are serialisable only for internal caching in memory are `low`.
- Hashed passwords are less sensitive than plaintext but still worth excluding: `low`.
- Report the class once, not once per use.
