# Agent Decomposition

How the AIxCC finalists split vulnerability discovery across agents, and what it means
for this workspace's stages and hunters. Part of `knowledge/aixcc/`.

## Roles the finalists converged on

Different teams used different names. The roles are the same.

| Role | Job | AIxCC example | Ours |
|------|-----|---------------|------|
| Scout | From the entry point, rank functions that handle untrusted input | Team Atlanta CPUA | Stage 02 sources and entry points |
| Cartographer | Expand the call graph from those functions, flag sinks as it goes | Atlanta MCGA | Stage 02 flows |
| Librarian | Resolve a name to its definition, callers and callees | Atlanta CGPA, Theori SourceQuestions | `xref.py`, grep, the map |
| Sweeper | Scan code with no map: one function, or a chunk of related files | Theori full-mode LLM analysis | Missing. See Gaps |
| Detective | Take one candidate, decide real or false alarm, list trigger conditions | Atlanta BCDA, Theori VulnAnalyzer | Hunters' pair check, Stage 04 |
| Prover | Build an input that triggers it, run it | Atlanta BGA, Theori PovProducer | Not done. We write a witness instead |
| Patcher | Fix the root cause, re-validate | Every team | Stage 04 `fix` field |

## Pipelines

- **Forward (entry to sink).** Atlanta's MLLA walked from each fuzz harness through the
  call graph and flagged sinks on the way. Good: every candidate is reachable by
  construction. Bad: if the cartographer misses an edge, nothing downstream ever sees the
  sink. Atlanta named this dependency as their main weakness.
- **Backward (sink to entry).** Atlanta tried it and did not finish. Their write-up says
  both directions together would be stronger.
- **Candidate-centric.** Theori made the "bug candidate" the unit of work. Any source
  (static tool, LLM sweep, diff review, crash, external SARIF) emits a candidate, then
  one shared pipeline scores, analyses, dedupes and proves it. New detectors plug in
  without changing the back end.
- **Ensemble.** Atlanta ran three independent systems with different designs
  ("N-version") and several patch agents, and kept the first that validated. Shellphish
  ranked candidates by weighted votes over tools and LLMs. FuzzingBrain asked three
  models and took the majority.

## What this means here

1. Our map-first pipeline is the forward design, with the same weakness: a hunter only
   sees flows and lone nodes the mapper found. Add a map-independent sweep that emits
   candidates into the same triage (proposal P1 in `research/output/aixcc-notes.md`).
2. Our candidates file is already candidate-centric: any producer that writes the
   `shared/finding-format.md` shape joins dedupe and triage. Keep it that way. An imported
   SARIF file from another tool is just another producer (proposal P3).
3. Keep hunters narrow. A per-family prompt with the family's safe and unsafe shapes was
   how Atlanta's BCDA cut false alarms, which is what `knowledge/cwe/` gives each hunter.
4. Diversity beats repetition. A second opinion helps when it differs: another model,
   another direction (backward from the sink), or another prompt. Running the same hunter
   twice with the same prompt mostly repeats its mistakes.

## Budgets and stability

- The finalists who lost points mostly lost them to crashes, stalls and lost logs, not to
  weak analysis. The SoK paper says stability and accuracy decided placement.
- Spend in tiers. Theori scored every report with one cheap call (about $0.001) and ran
  the expensive source-browsing agent (about $0.50) only on the top 20 percent, under a
  per-task cap. Spend deep reading where the cheap pass says it pays.
- Agents hit turn limits and return nothing. Give each agent a fallback: write what it has,
  mark what it did not finish. `collect.py` already reports missing files so a run resumes.
- Smaller, cheaper models did well on narrow jobs. Trail of Bits used only non-reasoning
  models and finished second. Atlanta saw small models beat large ones at patching. Match
  the model to the job; reserve the strongest for triage of high-severity findings.
- Every tool and model change was checked against a fixed benchmark daily (Atlanta). Our
  equivalent is the golden sample runs and the blind evaluations.
