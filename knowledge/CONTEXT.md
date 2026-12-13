# SAST Knowledge

Layer 3 reference material distilled from studying how the NSA SARD Juliet test suite is
designed. Languages in scope: {{LANGUAGES}}. Built and maintained through `research/CONTEXT.md`.

Agents load single files from here, never the whole folder.

## Layout

| Folder | Holds | Loaded By |
|--------|-------|-----------|
| `juliet/` | How Juliet structures a test case: CWE grouping, bad and good variants, flow-variant patterns, node kinds | Stage 02 mapper, Stage 03 hunter selection, research |
| `cwe/` | One folder per CWE family: `index.md` plus one sub-file per sub-topic (sinks, sanitisers, safe and unsafe shapes, false positives) | The matching hunter: index first, then only the sub-files its worklist names |
| `languages/` | One file per language: source and sink APIs, idioms that hide flows | Stage 02 mapper, hunters that need it |
| `aixcc/` | How the AIxCC finalists ran LLM vulnerability pipelines: agent roles, context, validation, false positives, diffs, patches | Stage 04 triage, the lead agent, skill authors. `index.md` says which sub-file |

## File rules

- 150 lines or fewer per file. Split rather than grow.
- Each `cwe/<family>/index.md` has: Scope, Sources, Sub-files, Juliet Cases Studied, and
  optional Rules across sub-files. The Sub-files table has columns Sub-file, CWEs, Sink
  kinds, Covers; `skills/hunter-kit/scripts/families.py` parses it.
- Each sub-file has: Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.
- Knowledge two families share lives in one sub-file, owned by one family. The other
  family's index lists it with a `../<owner>/<file>.md` path. Never copy it.
- Teach the pattern, not a single example. Each pattern lists the flow shapes it can hide behind.

## Status

| File | Status |
|------|--------|
| `juliet/test-case-anatomy.md` | Written. Naming, function roles, case types |
| `juliet/flow-patterns.md` | Written. Pattern vocabulary for the map's `pattern` field |
| `juliet/control-flow-patterns.md`, `juliet/data-flow-patterns.md` | Written. Tracing rules per pattern |
| `juliet/good-bad-pairs.md` | Written. bad, goodG2B, goodB2G decision method |
| `juliet/source-sink-kinds.md` | Written. `kind` vocabulary for map nodes |
| `juliet/cwe-taxonomy.md` | Written. Family proposal, awaiting human review |
| `cwe/` injection, memory-buffers, memory-lifetime, numeric, crypto-and-secrets, path-and-files, dead-code, malicious-code, external-calls | Written (first pass), split into index plus sub-files |
| `cwe/` web-output, info-exposure, resource-and-errors, access-control, deserialization | Written (second pass), index plus sub-files, per-language sink tables |
| `cwe/` concurrency, auth-and-secrets | Written (third pass), confirmed. Twins in seven languages in the mapper's relay-app sample |
| `languages/porting-guide.md` | Written. How to carry the patterns to any language |
| `languages/` c-cpp, java, python, javascript, go, csharp, rust | Written. Only C/C++ and Java are Juliet-backed |
| `aixcc/` index plus six sub-files | Written. Method knowledge from the AIxCC finals, notes in `research/output/aixcc-notes.md` |
