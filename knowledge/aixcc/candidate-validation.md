# Candidate Validation

How the AIxCC finalists decided whether a candidate was real before spending more on it,
turned into steps for Stage 04 triage. Part of `knowledge/aixcc/`. Read with
`skills/hunt-orchestrator/rules/dedupe-triage.md`, which owns the triage procedure.

## Two phases: cheap score, then deep read

Theori's systems received tens of thousands of candidate reports. They used:

1. **Score.** One short model call per report: is this likely or unlikely to be a real,
   reachable flaw? The score was the probability of "likely", averaged over several
   samples. About $0.001 per report.
2. **Analyse.** A source-browsing agent re-read the code for the top 20 percent by score,
   under a budget cap. About $0.50 per report.

The scoring prompt asked for an unbiased guess, not caution, and gave calibration
examples: an integer overflow computed from the real length of the input is unlikely to
trigger; one computed from a decoded length field in the input is likely. An injection
whose payload comes from server configuration cannot trigger; one from user input can.

Model-agnostic form: where a model exposes token probabilities, use them. Where it does
not, ask the same yes/no question k times (k = 3 or 5) and use the share of "likely" as
the score. Never let the score reject a candidate on its own. It only orders the work.

## Detective steps

Atlanta's bug candidate detection agent (BCDA) took one call path and one suspected
weakness type and ran four steps. Triage here does the same per group:

1. **Prune.** From every function on the path, keep only those that matter to this
   weakness type. Drop logging, metrics and helpers that never touch the value.
2. **Classify.** Judge with the family's knowledge in front of you: its unsafe and safe
   shapes and false positive traps. A generic "is this a bug" prompt is weaker.
3. **Key conditions.** For each hop from the entry point to the sink, write what must be
   true to take it: the `if`, the `switch` case, the `catch` taken, the nested call that
   must return a given value. Atlanta's example: `isAdmin()` hid two conditions, an admin
   search that returns results and a match on one result's `cn`.
4. **Record.** Write the result in a structured form a later stage can use.

The key conditions go in the finding's optional `trigger_conditions` list
(`shared/finding-format.md`). If one condition can never hold, the finding is `good1`
(unreachable) and is rejected. If one depends on something you cannot see, it is
`needs-human`.

## A witness instead of a proof

AIxCC counted a flaw only when an input crashed the program. We never run code, so the
nearest substitute is a written witness:

- Concrete attacker-chosen values for the tainted inputs (a field, a header, a length).
- The path those values take, every hop with file and line, and the key conditions above.
- For memory-lifetime claims (use after free, double free, uninitialised use) at least
  one full path through source lines where it happens. Theori's prompts made this a hard
  rule: do not assume such a path exists, show it.

`confirmed` needs a witness. Without one, the best status is `likely`.

## Where the flaw lives

Theori's location rules settle which function a finding names, which matters for dedupe
and for the fix:

| Situation | The flaw is in |
|-----------|----------------|
| B calls helper A in a dangerous way | B |
| A use after free fires in A because B left a dangling reference | B |
| The sink is in A, but B was responsible for sanitising before calling A | B |
| A allocates a fixed buffer and overflows it, whoever calls it | A |

## Matching an external report

For a report from another tool (SARIF), the finalists first checked it was sane: the
file, function and line it names exist. Then they matched it against their own
candidates, or ran the detective steps on it. Atlanta and Trail of Bits said "correct"
only when they had their own proof for the same flaw. That conservative choice kept
their accuracy high.
