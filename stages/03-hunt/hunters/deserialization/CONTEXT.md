# Hunter: Deserialization

Untrusted bytes turned into live objects: deserialization of untrusted data (CWE-502), data-driven class loading (470 when driven by data, shared with injection) and serializable sensitive classes (499). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

Knowledge gap: `knowledge/cwe/deserialization/` is not written yet (taxonomy priority 2). Use the
interim table below and the shared sub-files listed in Inputs, and cap confidence at medium.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> deserialization -o /tmp/deserialization-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Kinds | `knowledge/juliet/source-sink-kinds.md` | Sink kinds, Sanitiser kinds | Vocabulary until the family folder exists |
| Shared sub-files | `knowledge/cwe/injection/reflection.md` | Full file | Cwe-470 class by name |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Interim knowledge

| Sink | Unsafe when | Real guard |
|------|-------------|------------|
| `deserialise` | `pickle.load(s)`, `yaml.load` without `SafeLoader`, `marshal`, `shelve`, `jsonpickle`, Java `ObjectInputStream.readObject`, `XMLDecoder`, .NET `BinaryFormatter`, `NetDataContractSerializer`, `TypeNameHandling` not `None`, PHP `unserialize`, Ruby `Marshal.load` | Data-only format (JSON into plain types), `yaml.safe_load`, type allowlist filter (`ObjectInputFilter`, `SerializationBinder`) |
| class from data | Type name read from the payload then instantiated | Fixed map from id to type |
| sensitive class | Class holding secrets that implements `Serializable` (499) | `transient` fields or no serialization |

## Family checks

- **Any untrusted origin.** Requests, cookies, message queues, caches and files a user can upload all count. A signed blob is the B2G twin only if the signature is verified before decoding.
- **Library defaults.** Check the version and loader: `yaml.load` is safe only with a safe loader; Jackson and Json.NET are risky only with polymorphic typing on.
- **Gadget reach.** You do not need a gadget chain to report CWE-502; note which libraries on the classpath make it worse.

## Pair check in this family

goodG2B: the bytes come from the program itself or a store the attacker cannot write. goodB2G: a safe loader, a type allowlist, or a verified signature runs before decoding.

## Severity guide

| Case | Severity |
|------|----------|
| Native deserialization of request or cookie data | critical |
| Untrusted file or queue data deserialized | high |
| Polymorphic JSON with a type allowlist gap | medium |
| Serializable sensitive class | low |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: every deserialise call and loader configuration in files the worklist touches in the files the worklist touches.
3. Write `stages/03-hunt/output/deserialization-candidates.json` with id prefix `des`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Origin named | Every finding names where the bytes come from and who can write them |
| Validator clean | `validate_candidates.py` reports no errors |
