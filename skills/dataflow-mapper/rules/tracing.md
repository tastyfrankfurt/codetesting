# Rule: Tracing Flows

Loaded at step 4. A FLOW says: this source's value reaches this sink along this path.
It never says whether that is a weakness. The pattern vocabulary and the detailed rules
per pattern live in `knowledge/juliet/`. This file is the procedure.

## Forward pass, per source

1. Name the variable the source writes. Write it down as the tracked value.
2. Read forward in the function. At each statement ask the four Juliet questions:
   - Is it **copied**? Track the new name too (`copy`, `alias`).
   - Is it **overwritten** with a safe value? Taint stops on that path only.
   - Is it **passed or returned**? Follow the call into the callee's parameter, or the
     return to the caller (`cross-function`, `cross-file`). Cite the call line as a hop.
   - Is it **stored**? In a container, field, global, file, cache or queue? Follow every
     reader (`via-container`, `via-global`, `via-storage`).
3. When a call target is not a plain function (pointer, callback, virtual, interface,
   reflection), list the possible targets per `data-flow-patterns.md` rules 6 and 8 and
   follow each one that can reach a sink.
4. Stop at a sink and write the FLOW. Keep tracing past it if the value flows on.
5. Stop when the value dies, leaves the target, or you reach the hop budget (below).

## Backward pass, per high-risk sink

From each `os-command`, `sql-query`, `code-eval`, `template-render`, `deserialise`,
`memory-copy`, `file-path`, `library-load` and `http-request` sink, ask where its
dangerous argument comes from. Walk callers until you meet a source, a constant or the
hop budget. This catches sources the forward pass entered under a different name.

## Guards on the path

Between source and sink, every condition that decides whether the sink runs gets the
treatment in `control-flow-patterns.md`:

- Resolved true: the flow is real. Name the guard's pattern if it is the hardest shape.
- Resolved false: no flow. Add the sink branch to `unreached` with kind
  `unreachable-branch`, citing the guard line, and mention it in `notes`.
- Unknown: the flow is real for the branch that carries taint.

## Sanitisers on the path

List a sanitiser id in the flow's `sanitisers` only when all three hold:

1. It is on the path: the value that reaches the sink passed through it.
2. It dominates the sink: no branch reaches the sink around it.
3. Its kind protects the sink's family, per the kinds table and the language file
   (`parameterise` for SQL, `canonicalise` plus a base check for paths, `encode` for the
   matching output context, `type-convert` for anything a number cannot break).

If a sanitiser fails a test, leave it out of `sanitisers` and say why in the flow's
`notes`, for example `"san-3 escapes HTML but the sink is a shell"`. Hunters rely on this.
Still record the flow when a valid sanitiser is present: a sanitised flow is the
`goodB2G` shape and tells the hunter the code was checked.

## Writing the FLOW

```json
{"id": "flow-1", "source": "src-1", "sink": "snk-4", "sanitisers": [],
 "path": [{"file": "app.py", "line": 15}, {"file": "app.py", "line": 16},
          {"file": "shell.py", "line": 8}, {"file": "shell.py", "line": 9},
          {"file": "shell.py", "line": 13}],
 "pattern": "cross-file", "confidence": "high",
 "notes": ["also copy (cmd built by concatenation)"]}
```

- `path` starts at the source line, ends at the sink line, and cites every call,
  return, store and read in between. A missing hop means `medium` at most.
- `pattern`: one id from `knowledge/juliet/flow-patterns.md`, the outermost shape that
  made the path hard to trace. Other shapes go in `notes`.
- `confidence`: start from the table in `flow-patterns.md`, then lower it for any
  uncited hop, unresolved dispatch target or assumption. State the assumption in `notes`.
- `notes` on a FLOW is optional. Use it for extra patterns, assumptions and rejected
  sanitisers. The shared format allows it.
- One FLOW per source and sink pair. If two distinct paths join the same pair, keep the
  one with fewest assumptions and mention the other in `notes`.

## Hop budget

Follow up to 8 hops (calls, returns, stores) per flow. Past that, or when the trail
enters code out of scope (a vendored library, a binary, another service), record the
partial flow with `low` confidence and a note on where it stopped. Never drop it.

## Good and bad pairs

Juliet's `goodG2B` shape (safe constant reaching the sink) is not a flow: no source is
involved. Its `goodB2G` shape (real source, valid sanitiser) is a flow with the
sanitiser listed. A `bad` shape is a flow with no valid sanitiser. Keeping the three
apart is what lets the hunters score precision.
