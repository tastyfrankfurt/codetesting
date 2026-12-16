# Rule: Dedupe and Triage

Loaded in Stage 04. Turns the triage seed from `dedupe.py` into verified findings in the
shape of `shared/finding-format.md`. Triage runs in a fresh context: it did not hunt, so
it reads the code again instead of trusting a hunter's reasoning.

## Merging

`dedupe.py` groups candidates mechanically. Triage confirms each group:

| Situation | Action |
|-----------|--------|
| Same file, line and CWE from two hunters | One finding. Keep the primary's id, list every id in `merged_from` |
| Same root cause at two sinks (one bad helper called twice) | Keep two findings, each with its own fix, unless one fix in the helper closes both. Then merge and name the helper |
| One global setting exposes many sinks (template autoescape off, a check disabled app-wide) | One finding at the setting's line, listing every sink in `evidence`. Keep a sink as its own finding only when fixing the setting would not close it (a raw `href`, a markdown renderer). Per-sink copies cost a reviewer time and hide the root |
| Related groups (overlapping lines, different CWE) | Keep separate, but rate together: an injection sink inside dead code is not reachable today, so it drops to `low` or becomes `needs-human`, and the dead-code finding rises |
| CWE claimed by two families (CWE-319 by crypto and external-calls) | The hunter that owns the sink kind keeps it, per the taxonomy. Merge the other into it |
| Inventory item (`cwe` empty, `info`) and a risk finding on the same call | Keep both. The inventory row is `confirmed` with no `fix`, and goes to the report's inventory section whatever the minimum severity |
| One root cause seen by two always-run hunters (a dormant debug route as CWE-489 and CWE-912) | One finding, both ids in `merged_from`. Keep the CWE of the hunter whose evidence is stronger and say why in `verifier_notes` |

When rows seem to clash on one line with two CWEs, ask one question: would a single fix
close both? If yes, it is one root cause: merge (last row, or the CWE-319 row when the
CWE is shared). If each needs its own fix, they are two weaknesses: keep separate and
rate together (related-groups row). Root cause is decided at the root-cause location from
`knowledge/aixcc/candidate-validation.md`, not by the line the hunters cited.

## Order of work

When there are more groups than you can read deeply, score first, then read
(`knowledge/aixcc/candidate-validation.md`):

1. **Score.** For each group, answer one question from the candidate text and the sink
   line only: is this likely a real flaw reachable from an entry point? Give an honest
   guess, not a cautious one. Where the harness allows, ask it k times (3 or 5) with
   fresh context and use the share of "likely" as the score.
2. **Read.** Verify groups in score order, high and critical severity first. Every group
   still gets a status: the score orders the work and never rejects on its own. A group
   you ran out of budget for is `needs-human` with "not deep-read" in `verifier_notes`.

## Verifying each finding

1. Re-read the sink line and every `flow_path` or map path hop yourself. Prune
   functions on the path that never touch the value, then write the key conditions for
   each hop (the branch, case or return value that must hold) into `trigger_conditions`.
   A condition that can never hold makes it `good1`.
2. Re-run the pair check from `skills/hunter-kit/rules/pair-verdict.md`. A goodG2B or
   goodB2G the hunter missed is a rejection. For dead-code, malicious-code and
   external-calls, re-check the reachability or intent evidence instead.
3. Set `status`:

| Status | When |
|--------|------|
| `confirmed` | You re-read every hop, the bad shape holds, no suitable guard, and you can state a witness in `trigger_conditions` or `verifier_notes`: attacker values and the path with lines. For non-taint, dead-code, malicious-code and external-calls findings the witness is the reachability or intent evidence |
| `likely` | Bad shape holds with one assumption you state (route reachable without login), or no witness yet |
| `needs-human` | A fact you cannot see decides it: deployment config, an out-of-scope caller, intent |
| `rejected` | A good twin, an unreachable sink, a false positive trap, or not a weakness |

4. Re-check `severity` and `confidence` against the scales, and against related groups.
5. Write `fix` for confirmed and likely findings: one or two sentences naming the
   strongest sanitiser from the family file, applied at the root-cause location, on
   every path to the sink. Never a catch-all. Checklist: `knowledge/aixcc/patching.md`.
6. Write `verifier_notes`: what you re-read, and for rejections the shape or trap.

A group whose only members come from the sweep (`sweep-chunk-NN`) had no family pair
check yet. Load the index and False Positive Traps of the family its `family` field names
before step 2, and raise confidence only on your own reading. Copy each `mapper:` note
into the triage notes for the next Stage 02 run.

## Settling a dispute

Load the family's `knowledge/cwe/<family>/index.md` and the sub-file for the finding's
CWE (False Positive Traps) only when a verdict is unclear. Traps that cut across
families (project idioms, configuration is not input, wrappers, added validation) are in
`knowledge/aixcc/false-positives.md`. For a new family with no
knowledge folder yet, use the hunter's interim table and prefer `needs-human` over
`confirmed`.

## Feeding back

At the end of the triage notes, list each rejection pattern seen more than once, with
the family and the shape. Research adds these to the family's False Positive Traps, as
`knowledge/juliet/good-bad-pairs.md` asks. Also list every `suppressed` entry you
disagree with: a hunter suppressing a real flaw is the more dangerous error.

## Check before Stage 05

```
python3 skills/hunt-orchestrator/scripts/check_triage.py stages/04-triage/output/<slug>-findings.json \
    --seed stages/04-triage/output/<slug>-triage-seed.json --target targets/<project>
```

Every candidate id must land in exactly one `merged_from`, rejected ones included.
