# Rule: Pair Verdict

Loaded by every CWE family hunter at step 4. It turns `knowledge/juliet/good-bad-pairs.md`
into a fixed check per work item, so a hunter reports only the Juliet `bad` shape and
records every look-alike it set aside. Read `good-bad-pairs.md` once before using this.

## Why pairs

Juliet ships every flawed function with twins that differ by one fact: the source is
trusted (goodG2B), the sink is guarded (goodB2G), or the bad branch cannot run (good1).
A tool that flags all three is noise. A hunter earns trust by naming which fact is
missing for each item it reports, and which fact is present for each item it drops.

## The check, per flow or lone node

Answer the four questions in order. Each answer cites a file and line.

| Step | Question | If yes |
|------|----------|--------|
| 1 G2B | Is every reaching definition of the sink argument a constant, a value the attacker cannot set, or already validated for this CWE? | Suppress as `goodG2B` |
| 2 good1 | Does a guard that resolves to a fixed value stop the sink from running, or does the sink sit in a function with no caller (check with `xref.py`)? | Suppress as `good1`, add a `dead-code:` note |
| 3 B2G | Is the sink a safe form, or is a check that suits this CWE on every path before it, on the same variable, unchanged since? | Suppress as `goodB2G` |
| 4 bad | None of the above | Report |

Lone nodes (no flow in the map) start at step 1 with the question reversed: find where
the sink argument comes from. If you trace it to an untrusted source, report it and say
the map missed the flow. If it is trusted, suppress as `goodG2B`. If it is a non-taint
weakness (hard-coded key, weak hash, missing free), skip steps 1 and 3 and judge it
against the family's Unsafe and Safe Shapes instead.

## Making the twin

When a step is unclear, write the minimal twin in your head, the way Juliet does:

- For G2B, replace the source with a constant. Would the code then be safe? If the sink
  is still unsafe with a constant (hard-coded key, `MODE_ECB`), it is not a taint issue.
- For B2G, add the strongest sanitiser from the family file right before the sink. If
  the code already has something equivalent on every path, it is the B2G twin.

## What does not count as the good twin

- A sanitiser for another family (HTML encode before SQL, length check before a signed
  subtraction).
- A check on some paths only, a check after use, a check on a copy while the original
  is used, a check that only logs.
- A "constant" read from a file, env var, property, database or request.
- A comment or a function name that claims safety (`safe_`, `sanitize`). Read the body.

## Evidence the check accepts

- A caller, callee, guard or definition counts only when a tool found it in the code
  (`xref.py`, grep, the map). Models invent callees from memory; recall is a place to
  look, not evidence. See `knowledge/aixcc/context-gathering.md`.
- A use-after-free, double-free or uninitialised-use claim names at least one full path
  through source lines where it happens. "It could be freed elsewhere" is not a finding.
- Report the root-cause location: the caller that passes bad data, or the function that
  should have sanitised, not a thin wrapper or the line where the effect shows. The table
  is in `knowledge/aixcc/candidate-validation.md`.

## Writing it down

Every reported finding's `reasoning` ends with one line in this form:

```
Pair check: bad. G2B ruled out: <why the source is untrusted, file:line>. B2G ruled out: <why no guard suits, file:line>.
```

Every suppressed item goes in the file's `suppressed` list:

```json
{"ref": "flow-3", "file": "db.py", "line": 17, "shape": "goodB2G",
 "reason": "int() at app.py:27 then bound ? at db.py:17, both suit CWE-89 and dominate the sink"}
```

`shape` is `goodG2B`, `goodB2G`, `good1` or `not-family` (the node belongs to another
hunter). Dead-code, malicious-code and external-calls use `live` and `legitimate` instead,
see their CONTEXT.md files.

## Confidence after the check

| Result | Confidence |
|--------|-----------|
| Every hop read, source untrusted, no suitable guard | high |
| One fact assumed (route reachable without login, value length unknown) | medium, state the assumption |
| Could not decide between bad and a good twin | low, name the missing fact |
| Family has no `knowledge/cwe/` file yet | medium at most |

Never raise confidence above the map's own `confidence` for the flow unless you re-read
every hop yourself and say so.
