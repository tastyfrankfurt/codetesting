# Stage 02: Data-flow Map

Build the one shared map of sources, sinks, sanitisers and the paths between them.
Every hunter reads this map instead of re-reading the whole codebase.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Previous stage | `../01-intake/output/<target-slug>-intake.md` | Full file | Scope and entry points |
| Format | `../../shared/dataflow-map-format.md` | Full file | Exact output shape |
| Skill | `../../skills/dataflow-mapper/SKILL.md` | Full file | How to build the map. It loads its own `rules/` on demand |
| Knowledge | `../../knowledge/languages/<lang>.md` | Sources, Sinks | APIs to treat as sources and sinks |
| Knowledge | `../../knowledge/juliet/flow-patterns.md` | Pattern list | Vocabulary for the `pattern` field |
| Knowledge | `../../knowledge/juliet/source-sink-kinds.md` | Kind tables | Vocabulary for node `kind` fields |
| Knowledge | `../../knowledge/languages/porting-guide.md` | Full file | Only when no language file exists for the target |
| Target | `targets/<project>/` | Files in scope only | The code |

## Process

Follow `skills/dataflow-mapper/SKILL.md`. It covers these steps with scripts and rules:

1. Find sources from each entry point: network, file, environment, CLI, IPC and database reads.
2. Find sinks: command execution, queries, memory copies, file paths, deserialisation, crypto calls, outbound network calls.
3. Trace each source toward sinks across functions and files. Record sanitisers met on the way.
4. Record outbound network calls in `external_calls` even when no flow reaches them.
5. Record functions and branches no entry point reaches in `unreached`.
6. Add `cwe_hints` to sources and sinks so Stage 03 can choose hunters.
7. Write the JSON map and a short markdown summary to `output/`.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Valid shape | JSON parses and matches `dataflow-map-format.md` |
| Locations | Every node has a file and line that exist in the target |
| Coverage | Every entry point from intake appears in `entry_points` |
| Honesty | Paths the mapper could not finish are in `notes`, not dropped |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Data-flow map | `output/<target-slug>-dataflow.json` | JSON per the shared format |
| Map summary | `output/<target-slug>-dataflow.md` | Markdown: counts, notable flows, gaps |
| Seed and working map | `output/<target-slug>-seed.json`, `-working.json` | Kept for audit |
