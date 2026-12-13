# Delta Scan

Reviewing a change (a diff, a pull request, a range of commits) instead of a whole
codebase. AIxCC ran 32 of its challenge projects this way. Part of `knowledge/aixcc/`.

## What is reportable

Theori's diff agent had one rule above the rest: report flaws the change introduced, or
flaws the change made reachable. A flaw that existed before the change is out of scope
for a delta review, however real. Record it as a note for a later full review, not as a
finding of this one.

## Method

1. **Understand before judging.** For refactors, first write what the change does, then
   look for security effects. Many changes are only moves and renames.
2. **Read whole changed functions**, not only the hunks. A changed line's guard or sink is
   often outside the hunk.
3. **Prune the diff.** Theori ran two agents in parallel: one on the full diff, one on a
   diff pruned to files the build actually compiles. The pruned one had far fewer false
   positives. Our form: drop hunks in tests, docs, build files and code no entry point
   reaches (the map's `unreached` list), and say what was dropped.
4. **Trace both ways through a changed check.** For each modified condition, follow the
   path when it passes and when it fails. Changed checks hide off-by-one and inverted
   logic.
5. **Distrust added validation.** A change that adds a security check may add the flaw
   (see `false-positives.md`).
6. **Treat every changed sink and every changed sanitiser as a candidate**, even when the
   change looks harmless. FuzzingBrain's simplest delta strategy marked every modified
   function as a suspect, then let validation filter.

## How it fits this workspace

A delta scan still runs every stage. The difference is scope:

| Stage | Full scan | Delta scan |
|-------|-----------|------------|
| 01 intake | Whole tree | Whole tree for entry points, plus the diff as the scope list |
| 02 data flow | All flows | Flows that touch a changed line, plus their entry points |
| 03 hunt | Planned hunters | Same plan, worklists cut to flows touching the diff |
| 04 triage | All candidates | Also reject findings the change did not introduce or expose |

Nothing here is built yet. It is proposal P2 in `research/output/aixcc-notes.md`.
