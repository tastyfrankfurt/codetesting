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
| Related groups (overlapping lines, different CWE) | Keep separate, but rate together: an injection sink inside dead code is not reachable today, so it drops to `low` or becomes `needs-human`, and the dead-code finding rises |
| CWE claimed by two families (CWE-319 by crypto and external-calls) | The hunter that owns the sink kind keeps it, per the taxonomy. Merge the other into it |
| Inventory item (`cwe` empty, `info`) and a risk finding on the same call | Keep both. The inventory row is `confirmed` with no `fix`, and goes to the report's inventory section whatever the minimum severity |
| One root cause seen by two always-run hunters (a dormant debug route as CWE-489 and CWE-912) | One finding, both ids in `merged_from`. Keep the CWE of the hunter whose evidence is stronger and say why in `verifier_notes` |

## Verifying each finding

1. Re-read the sink line and every `flow_path` or map path hop yourself.
2. Re-run the pair check from `skills/hunter-kit/rules/pair-verdict.md`. A goodG2B or
   goodB2G the hunter missed is a rejection. For dead-code, malicious-code and
   external-calls, re-check the reachability or intent evidence instead.
3. Set `status`:

| Status | When |
|--------|------|
| `confirmed` | You re-read every hop, the bad shape holds, no suitable guard |
| `likely` | Bad shape holds with one assumption you state (route reachable without login) |
| `needs-human` | A fact you cannot see decides it: deployment config, an out-of-scope caller, intent |
| `rejected` | A good twin, an unreachable sink, a false positive trap, or not a weakness |

4. Re-check `severity` and `confidence` against the scales, and against related groups.
5. Write `fix` for confirmed and likely findings: one or two sentences naming the
   strongest sanitiser from the family file, applied at the sink or the source.
6. Write `verifier_notes`: what you re-read, and for rejections the shape or trap.

## Settling a dispute

Load the family's `knowledge/cwe/<family>/index.md` and the sub-file for the finding's
CWE (False Positive Traps) only when a verdict is unclear. For the five families with no
knowledge folder, use the hunter's interim
table and prefer `needs-human` over `confirmed`.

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
