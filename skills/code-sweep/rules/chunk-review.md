# Rule: Chunk Review

What one sweep agent does with one chunk of related files. Loaded by
`stages/03-hunt/hunters/sweep/CONTEXT.md`. The method is Theori's AIxCC full-mode
sweep, written for a model that never runs code (`knowledge/aixcc/context-gathering.md`).

## Why a sweep

Family hunters only see what the data-flow map holds. If the mapper missed a source, a
sink or a hop, no hunter ever looks there. The sweep reads code without the map, so it
catches what the map missed. It is cheap and over-inclusive on purpose: triage filters.

## Reading the chunk

Read every function in the chunk's files, whole, top to bottom. For each one, note in
scratch (not the output):

| List | What goes in it |
|------|-----------------|
| Actions | Allocations, frees, reference counts, the largest offset each buffer is accessed at, each branch condition in a few words, each loop, each call that leaves the process (shell, SQL, file, network, eval, deserialise, template) |
| Sinks | Every line that could trigger a weakness if reached with bad data. Over-include: a borderline sink goes in with the invariant that keeps it safe |
| Invariants | What the function assumes about its arguments or state (non-null, length at most N, already escaped, caller holds the lock). If broken, the function is unsafe |

Then look across functions: does any caller in the chunk break an invariant a callee
assumes? Does a value from a parameter, a request, a file, the environment or the network
reach a sink in another function? Interprocedural flaws are the reason chunks hold
related files.

## Deciding what to write

For each sink:

1. If its line is in the file's `mapped_lines` (or within two lines), the map already
   holds it and a family hunter will judge it. Skip it, unless you think the map got it
   wrong; then write a `mapper:` note with the file, line and what was missed.
2. Find where the sink's argument comes from, with `xref.py` or grep, not from memory.
   Trusted (a constant, a config value no attacker writes): skip it.
3. Otherwise write a finding. Name the owning family from `knowledge/juliet/cwe-taxonomy.md`
   in `family`, and the most specific CWE that family lists.

For each broken invariant across functions, write a finding at the caller that breaks it
(the root-cause location rules are in `knowledge/aixcc/candidate-validation.md`).

Write an invariant you could not check (the caller is outside the chunk) as a note that
starts with the owning family, for example
`memory-buffers: parse.c:88 read_hdr assumes len <= 64; callers outside chunk-03`.

## Finding fields

Use `skills/hunter-kit/rules/candidate-file.md`, with these differences:

| Field | Sweep rule |
|-------|-----------|
| `id` | `swp-<chunk number>-NNN`: `swp-03-001` for chunk-03 |
| `hunter` | `sweep-chunk-NN`, the same as the file's `hunter` |
| `family` | The hunter that owns the finding. Required |
| `confidence` | `low` by default; `medium` when you traced every hop yourself. Never `high` |
| `flow_path` | Write the hops you traced. The map has no flow for these |
| `reasoning` | Ends with the line below |

```
Sweep check: map missed <the source, sink or hop it lacks>. Owner <family>. Reached from <entry point file:line, or "not shown">.
```

Use `suppressed` for sinks you set aside as trusted, with shape `goodG2B`, `goodB2G` or
`good1` and `ref` as `file:line` (there is no map id), so triage sees what was checked.

## Limits

- Stay inside the chunk's files, except for short `xref.py` or grep lookups.
- Up to 20 findings per chunk. Past that, keep the highest severity and add a note that
  says how many more of each kind you saw.
- No knowledge files beyond the ones the CONTEXT.md names. Family knowledge is for
  triage, which reads every sweep finding with its family's False Positive Traps.
- A pattern that only resembles a textbook flaw is not a finding. Read the code that
  would prevent it (`knowledge/aixcc/false-positives.md`).
