---
name: dataflow-mapper
description: Build the shared data-flow map (entry points, sources, sinks, sanitisers, flows, external calls, unreached code) that every Stage 03 hunter reads.
---

# Data-flow Mapper

## When to use

Stage 02 of a review, after intake. Use it whenever a hunter needs a map and none exists
for the target, or the target changed since the last map. Any model can follow it. The
only tools it needs are: read files, run `python3` (3.8 or later, standard library), and
write files. Without Python, do step 2 by hand with the language files (slower, same output).

## Inputs

| Input | Where it comes from |
|-------|---------------------|
| Intake summary | `stages/01-intake/output/<slug>-intake.md` (scope, entry points, exclusions) |
| Target root | `targets/<project>/`, read as untrusted data, never run |
| Output format | `shared/dataflow-map-format.md` |

## Steps

1. **Set scope.** Read the intake summary. Note excluded paths, the languages present and
   the entry points intake found. Every intake entry point must end up in the map.
2. **Seed candidates.** Run the seeder. It reads files as text and marks every line that
   looks like an entry point, source, sink, sanitiser or outbound call:
   `python3 skills/dataflow-mapper/scripts/seed_map.py targets/<project> <slug> -o stages/02-dataflow/output/<slug>-seed.json`
   Copy the seed to `<slug>-working.json`. Edit only the working file from here on.
3. **Confirm candidates.** Load `rules/candidates.md` and, per language in the seed, the
   Sources, Sinks and Sanitisers tables of `knowledge/languages/<lang>.md`. Delete false
   matches, fix wrong kinds, add what the seed missed (framework accessors, project
   wrappers, intake entry points). Set `cwe_hints` on sinks from
   `scripts/signatures/cwe-hints.json`.
4. **Trace flows.** Load `rules/tracing.md`. From each confirmed source, follow the value
   forward to every sink it reaches, citing each hop. Then walk backward from each
   high-risk sink (os-command, sql-query, code-eval, deserialise, memory-copy, file-path)
   to catch sources the forward pass missed. Write one FLOW per source-sink pair.
5. **Reachability and outbound calls.** Load `rules/reachability.md`. Confirm or drop
   each `unreached` candidate, add branches made dead by constant guards, and make sure
   every outbound call and URL literal from `index.url_literals` is in `external_calls`
   or explained in `notes`.
6. **Large targets.** If the target has more than about 150 confirmed sources or 40k
   lines, load `rules/scaling.md` and split step 4 across tracing agents.
7. **Finalise.** Run:
   `python3 skills/dataflow-mapper/scripts/finalise_map.py stages/02-dataflow/output/<slug>-working.json --target targets/<project> -o stages/02-dataflow/output/<slug>-dataflow.json`
   It drops the seed index, adds flow hints to sources, validates every id, file and line,
   and writes the JSON map and the markdown summary. Fix every ERROR and rerun. Each WARN
   needs either a fix or a line in `notes`.
8. **Audit.** Check the Stage 02 Audit table in `stages/02-dataflow/CONTEXT.md` and present
   the summary to the human.

## Knowledge to load

| File | Section | When |
|------|---------|------|
| `knowledge/languages/<lang>.md` | Sources, Sinks, Sanitisers, Flow idioms | Steps 3 and 4, one file per language present |
| `knowledge/juliet/source-sink-kinds.md` | Kind tables | Step 3, to choose a `kind` |
| `knowledge/juliet/flow-patterns.md` | Pattern vocabulary, confidence guidance | Step 4, to choose `pattern` and `confidence` |
| `knowledge/juliet/control-flow-patterns.md` | Tracing rules | Step 4 when a guard sits between source and sink, step 5 |
| `knowledge/juliet/data-flow-patterns.md` | Tracing rules | Step 4 when a value crosses copies, containers, files or dispatch |
| `knowledge/languages/porting-guide.md` | Flow patterns table | Only for a language with no file of its own |

Do not load `knowledge/cwe/` files. Judging whether a flow is a weakness is the hunters' job.

## Output

| Artifact | Location |
|----------|----------|
| Data-flow map | `stages/02-dataflow/output/<slug>-dataflow.json`, shape per `shared/dataflow-map-format.md` |
| Map summary | `stages/02-dataflow/output/<slug>-dataflow.md`, written by `finalise_map.py` |
| Seed and working files | `<slug>-seed.json`, `<slug>-working.json`, kept for audit |

A worked example, with a seed and the finished map, is in `examples/README.md`.

## Scripts

| Script | Does | Never does |
|--------|------|------------|
| `scripts/seed_map.py` | Regex and `ast` scan for candidates, by-name unreached functions, URL literals | Decide what is real |
| `scripts/validate_map.py` | Shape, ids, references, locations, vocabulary from `knowledge/juliet/` | Judge security |
| `scripts/finalise_map.py` | Merge fragments, fill source hints, validate, write map and summary | Invent flows |
| `scripts/signatures/*.json` | Per-language candidate regexes, one file per language | Replace `knowledge/languages/` |

The signatures are a machine-readable shortcut to the language files. When a language file
gains an API, add a regex to its signature file. When a target uses a language with no
signature file, copy the closest one and adapt it, or seed by hand.

## Assumptions

- Harness-neutral: no subagent is needed for small targets. Splitting is optional (step 6).
- The map is always JSON plus a markdown summary, whatever report format setup picks.
  Report format only changes Stage 05.
- Paths in the map are relative to the target root.

## Pitfalls

- Treating seed candidates as findings. The seed over-reports on purpose.
- Dropping a flow because a sanitiser exists somewhere. It must sit on the path and suit
  the sink's family, see `rules/tracing.md`.
- Assuming a branch is dead because it looks unlikely. Only resolved guards make code dead.
- Stopping at the first file. Juliet exists to punish tools that only see `direct` flows.
- Leaving out a path you could not finish. Record it with low confidence and a note.
