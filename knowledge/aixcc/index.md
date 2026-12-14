# AIxCC: Lessons From Cyber Reasoning Systems

Method knowledge distilled from DARPA's AI Cyber Challenge (AIxCC, finals August 2025).
Seven finalist teams built cyber reasoning systems (CRSs) that found, proved and patched
bugs in real open-source projects without human help. Their code and write-ups are public.
We studied how they split the work between agents, gathered context, filtered false
positives and wrote patches. We did not run any CRS. Sources and the per-team comparison
are in `research/output/aixcc-notes.md`.

Unlike `knowledge/juliet/` (what a flaw looks like) and `knowledge/cwe/` (where a family's
flaws hide), these files teach how an LLM pipeline should work. Load one sub-file when the
step you are doing is named in its Loaded By column. Never load the whole folder.

## What transfers and what does not

AIxCC systems could run code: a crash under a sanitiser was their ground truth, and most
of their bugs were proved by fuzzers. This workspace never runs target code. So:

| AIxCC practice | Transfers? | Our static form |
|----------------|-----------|-----------------|
| Agent roles with narrow jobs and hand-offs | Yes | Stage split, hunters per family, fresh-context triage |
| Tool-grounded code navigation, structured context | Yes | `xref.py`, the map, read-whole-definition rule |
| Cheap score first, deep analysis only for the top share | Yes | Two-phase triage |
| Key conditions from entry point to sink | Yes | `trigger_conditions` on findings |
| Proof of vulnerability (PoV) by running an input | No | A written witness: input values plus the exact path with lines |
| Patch validated by re-running PoVs and tests | No | Patch review checklist in `patching.md` |
| Fuzzing, concolic execution, coverage feedback | No | Out of scope |

## Sub-files

| Sub-file | Covers | Loaded By |
|----------|--------|-----------|
| `agent-decomposition.md` | Roles, pipelines, forward and backward search, ensembles, budgets | Lead agent planning Stage 03, skill authors |
| `context-gathering.md` | Navigation tools, lookup order, chunking related files, output caps | Stage 02 mapper, hunters reading paths |
| `candidate-validation.md` | Two-phase triage, key conditions, witnesses, root-cause location | Stage 04 triage |
| `false-positives.md` | Precision over breadth, voting, traps the finalists wrote down | Stage 04 triage, hunters at the pair check |
| `delta-scan.md` | Reviewing a diff or pull request instead of a whole codebase | Stage 01 when the scope is a diff |
| `patching.md` | Writing the `fix` field: root cause, every path, review checklist | Stage 04 fix field, Stage 05 |

## Rules across sub-files

- Precision decided the final ranking. The scoring cut points sharply for low accuracy,
  and the team with the highest raw score finished third after its penalty. Report fewer,
  better-proved findings. See `false-positives.md`.
- A claim with no evidence the model can re-read is a guess. Every hop, callee, guard and
  condition cites a file and line found with a tool, not recalled.
- Specialised agents with a narrow job beat one general agent. Every finalist that wrote
  about it said so. Our hunters per family already follow this.
- LLMs did best on logic flaws, injection, path handling and Java. Memory-lifetime bugs
  (use-after-free, double free) were the hardest to judge without running code. Ask for a
  stronger witness there.
