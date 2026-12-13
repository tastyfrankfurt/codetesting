# Deserialization: Polymorphic Mappers

Part of `index.md`. CWE-502 in text formats when the document names the type to build:
JSON type hints, YAML tags and XML class attributes.

## Sinks

| Language | Risky configuration | Safe configuration |
|----------|---------------------|--------------------|
| Java | Jackson `enableDefaultTyping`, `activateDefaultTyping` with a permissive validator, `@JsonTypeInfo(use = Id.CLASS)` on `Object` fields; SnakeYAML `new Yaml()` before 2.0 (`Constructor` builds any class); XStream without `allowTypes`; Fastjson `autoType` | Jackson without default typing or with `BasicPolymorphicTypeValidator` allowlist; SnakeYAML `SafeConstructor` or 2.x defaults; XStream `addPermission` allowlist |
| C# | Json.NET `TypeNameHandling` other than `None` (`Auto`, `Objects`, `All`) without a `SerializationBinder`; `JavaScriptSerializer` with `SimpleTypeResolver`; `XmlSerializer` with a type from input; `DataContractJsonSerializer` with a broad `KnownTypes` | `TypeNameHandling.None`; `System.Text.Json` (no type names by default); a binder that allows a fixed list |
| Python | `yaml.load(data)` or `yaml.load(data, Loader=yaml.Loader)` or `UnsafeLoader`, `yaml.unsafe_load`, `ruamel.yaml` `typ="unsafe"` | `yaml.safe_load`, `Loader=yaml.SafeLoader`, `ruamel.yaml` `typ="safe"` |
| JS/TS | `js-yaml` `load` with the full schema in v3 (`DEFAULT_FULL_SCHEMA`) or custom function types; class-transformer `plainToInstance` with discriminators from input | `js-yaml` 4 `load` (safe by default), JSON into plain objects plus schema validation |
| Go | `yaml.v2` and `v3` into `interface{}` are data-only; type switches on a field from input that select handlers | Typed structs; an allowlist map from a type name to a constructor |
| C/C++ | Custom factories keyed by a type string from the document | Fixed map of allowed type names |
| Rust | `serde` with `#[serde(tag = "type")]` is bounded to the enum's variants (safe); `typetag` registries widen it | Closed enums |

## Sanitisers

| Guard | Notes |
|-------|-------|
| No type from data | The target type is fixed by the code. Strongest |
| Allowlist validator | A fixed list of permitted subtypes (Jackson `PolymorphicTypeValidator`, Json.NET `ISerializationBinder`) |
| Safe loader | YAML safe loaders that build only plain maps, lists and scalars |

## Unsafe Shapes

1. **Global default typing.** One mapper-wide switch makes every `Object` field a
   gadget entry point. Pattern: `direct` from any endpoint that uses the mapper.
2. **Full YAML loader.** `yaml.load(request.data)`; tags like `!!python/object/apply`
   run code. Patterns: all.
3. **Type name honoured.** Json.NET `$type` or Fastjson `@type` read from the payload.
4. **Config file from users.** YAML or XML configs uploaded or edited by tenants, then
   loaded with a full loader.

## Safe Shapes

- goodG2B: the YAML or JSON is a file shipped with the program.
- goodB2G: a safe loader, `TypeNameHandling.None`, or an allowlist validator is applied
  before the decode.

## False Positive Traps

- `yaml.load(..., Loader=yaml.SafeLoader)` and `yaml.load` in PyYAML 6 without a
  `Loader` (which raises) are not findings.
- `@JsonTypeInfo(use = Id.NAME)` with a closed set of `@JsonSubTypes` is bounded.
- Typing enabled only on a mapper used for internal, signed messages is goodG2B; show it.
