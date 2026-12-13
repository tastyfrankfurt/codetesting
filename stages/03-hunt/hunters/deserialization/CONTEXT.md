# Hunter: Deserialization

Untrusted bytes turned into live objects: deserialization of untrusted data in native and polymorphic formats (CWE-502), data-driven class loading (470, owned by injection), mass assignment and prototype pollution (915, 1321), XML external entities and entity expansion (611, 776), and serializable or cloneable sensitive classes (499, 498). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> deserialization -o /tmp/deserialization-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/deserialization/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like, per language |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Any untrusted origin.** Requests, cookies, message queues, caches and files a user can upload all count. A signed blob is the B2G twin only if the signature is verified before decoding.
- **Library defaults.** Check the version and loader: `yaml.load` is safe only with a safe loader; Jackson and Json.NET are risky only with polymorphic typing on.
- **Gadget reach.** You do not need a gadget chain to report CWE-502; note which libraries on the classpath make it worse.
- **Hidden parsers.** XML parsers, YAML config loaders and model-weight loaders (`torch.load`, `joblib`) are decoders too; the mapper may not mark them, so sweep for them.
- **Binding.** Request bodies bound onto ORM entities are 915 when a sensitive field (role, owner, price) is writable.

## Pair check in this family

goodG2B: the bytes come from the program itself or a store the attacker cannot write. goodB2G: a safe loader, a type allowlist, or a verified signature runs before decoding.

## Severity guide

| Case | Severity |
|------|----------|
| Native deserialization of request or cookie data | critical |
| Untrusted file or queue data deserialized | high |
| Polymorphic JSON with a type allowlist gap | medium |
| XXE reading files or reaching internal hosts | high |
| Mass assignment of role or owner | high |
| Serializable sensitive class | low |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: every deserialise call, XML parser factory, YAML loader and model binding in the files the worklist touches.
3. Write `stages/03-hunt/output/deserialization-candidates.json` with id prefix `des`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Origin named | Every finding names where the bytes come from and who can write them |
| Validator clean | `validate_candidates.py` reports no errors |
