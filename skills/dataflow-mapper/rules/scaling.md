# Rule: Large Targets

Loaded at step 6, only when one agent cannot hold the target. Splitting is optional and
harness-neutral: any harness that can start an agent with a prompt, let it read files and
collect what it writes can run this. Without subagents, do the slices one after another.

## When to split

Split step 4 when any of these hold:

- More than about 150 confirmed sources, or more than about 40k lines in scope.
- The target has independent parts (services, packages, plugins) with few calls between them.
- A single tracing pass has already lost track of earlier hops.

Steps 1 to 3, 5 and 7 stay with the lead agent. Only tracing is split.

## How to slice

Pick one slicing and say which in `notes`:

| Slice by | Good for | Watch for |
|----------|----------|-----------|
| Entry point group | Web apps, APIs, CLIs with many commands | Shared helpers traced twice. Dedupe at merge |
| Package or module | Monorepos, libraries | Flows that cross slices. See hand-offs below |
| Sink family | Huge targets, quick first pass | Same source traced by several agents |

## Briefing a tracing agent

Give each agent only:

1. This skill's `rules/tracing.md`.
2. The working map path (read-only for the agent).
3. The list of source ids (or sink ids, for a backward slice) it owns.
4. Its id prefix, for example `flow-b-`, so ids never clash.
5. Its output path: `stages/02-dataflow/output/<slug>-flows-<slice>.json`.
6. The language files for the languages in its slice.

The agent writes a fragment, not a map:

```json
{"flows": [FLOW], "sources": [], "sinks": [], "sanitisers": [], "notes": ["..."]}
```

New nodes it finds go in the fragment's node lists, with ids under its own prefix
(`src-b-1`). It never edits the working map.

## Hand-offs between slices

When a trace leaves the agent's slice, it records a partial flow ending at the last hop
inside its slice, with `low` confidence and a note
`"hand-off: continues into <file>:<line>"`. The lead agent either finishes these itself
after the merge, or runs one more agent on all hand-offs together.

## Merging

```
python3 skills/dataflow-mapper/scripts/finalise_map.py stages/02-dataflow/output/<slug>-working.json \
  --target targets/<project> -o stages/02-dataflow/output/<slug>-dataflow.json \
  --merge stages/02-dataflow/output/<slug>-flows-*.json
```

Then, before calling the map done:

- Join hand-off pairs into single flows and delete the partials.
- Remove duplicate flows (same source and sink): keep the one with more cited hops.
- Rerun `finalise_map.py` without `--merge` on the cleaned working file.

## Budgets

Keep each tracing agent to about 40 sources or one entry point group, whichever is
smaller. Collect every fragment before merging. A missing or unparseable fragment means
that slice runs once more, then the gap goes in `notes`.
