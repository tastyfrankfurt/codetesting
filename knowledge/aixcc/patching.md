# Patching

What AIxCC showed about automatic fixes, for writing the `fix` field in Stage 04 and the
fix advice in the Stage 05 report. Part of `knowledge/aixcc/`. We do not apply patches.

## What went wrong in practice

The SoK paper had expert reviewers read patches that passed every automated check. About
38 to 46 percent (depending on the model) still had semantic problems. The failure modes:

| Failure | Looks like |
|---------|-----------|
| Treat the symptom | A null check at the crash site while the real flaw is the caller that passed null |
| Fix one path | The crashing path is closed, a second path to the same sink stays open |
| Change behaviour | Valid inputs now rejected or handled differently, and no test notices |
| Add a new bug | A leak on the new error path, a lock not released |
| Miss project knowledge | Ignore the project's own limit, helper or error convention |
| Suppress, not fix | Wrap the entry point in a catch-all so the proof stops crashing (Atlanta) |

Simple, textbook fixes (bounds checks, parser hardening against XXE, null checks, format
strings) were the ones models got right most often.

## Writing the fix field

1. Name the root-cause location from `candidate-validation.md`, not the line where the
   effect shows.
2. Cover every path the map and `xref.py` show into the same sink, or say the fix goes
   in a shared helper that closes them all.
3. Use the strongest sanitiser from the family's knowledge sub-file, and prefer the
   project's own helper when one exists. The organisers' reference fix for an AIxCC
   Commons Compress memory bug turned on the library's existing memory limit.
4. Say what valid behaviour must keep working, in a few words.
5. Never suggest catching and ignoring the error as the fix.

## Checklist for a reviewer

Before calling a proposed patch good, without running it:

- Does it change the root-cause function?
- Does every path to the sink pass through the new check?
- Is the check on the same variable that reaches the sink, with no change between them?
- Does every new error path clean up the way the function's other error paths do?
- Does it keep the function's contract for valid input?
- Is it minimal? AIxCC scoring preferred the narrowest patch that covered the flaw.

## Notes from the finalists

- Atlanta and FuzzingBrain validated each patch by rebuilding and re-running every known
  proof plus the project's tests. The organisers scored each patch against every team's
  proofs for the same flaw, because a patch that stops one proof may miss another.
- Several teams held patches that had no proof until late, because a wrong patch costs
  more than a late one.
- Atlanta ran several different patch agents and kept the first one that validated.
