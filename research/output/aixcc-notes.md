# AIxCC Research Notes

Working notes behind `knowledge/aixcc/`. Studied December 2026 from public write-ups and
source code read as text. No cyber reasoning system (CRS) was run.

## Sources

| Source | Used for |
|--------|----------|
| SoK: DARPA's AI Cyber Challenge, arXiv 2602.07666 (USENIX Security 2026) | Competition design, scoring, per-team comparison, patch study |
| SoK companion site, github.com/occia/aixcc-sok-webpage | Challenge, CPV and SARIF tables, accuracy formula |
| ATLANTIS technical report, arXiv 2509.14589, and team-atlanta.github.io blog | Atlanta design, MLLA agents (CPUA, MCGA, CGPA, BCDA, BGA) |
| theori.io blog: "AIxCC and RoboDuck", "Exploring traces" | Theori pipeline, scoring, agents |
| github.com/theori-io/aixcc-afc-archive, `prompts/default.yaml`, `crs/analysis/full.py` | Exact prompts, file chunking, classifier |
| blog.trailofbits.com, Buttercup posts (August 2025) | Buttercup design and costs |
| FuzzingBrain paper, arXiv 2509.07225 | 23 strategies, voting, delta and full scan |
| archive.aicyberchallenge.com | CRS repositories, challenge repositories |
| github.com/AIxCyberChallenge/afc-* | Challenge branches and their `.aixcc/` answer keys |

## The competition in brief

- Finals: 48 challenge projects (CPs) from 24 open-source repositories (14 C, 10 Java),
  63 injected vulnerabilities (CPVs) over 34 CWEs, plus real zero-days. 32 CPs were delta
  scans (review a diff), the rest full scans. Eight CPs had no injected bug.
- Points: proof of vulnerability (PoV, an input that crashes under a sanitiser) 2,
  patch 6, SARIF assessment 1 (judge a broadcast static-analysis report true or false),
  bundle up to 7 for linking them. Points decayed to half by the deadline.
- Accuracy multiplier `1 - (1 - r)^4` on the whole score. 13 SARIF reports were
  broadcast, 8 valid and 5 not, to test triage.
- Result: Atlanta 392.8, Trail of Bits 219.4, Theori 210.7 (largest penalty, -16.3),
  FuzzingBrain 153.7, Shellphish 135.9 (smallest penalty), 42-b3yond-6ug 105.0, Lacrosse 9.6.
- Fuzzing alone found 34 of 63 PoVs. Finalists found 22 more, credited mainly to LLM code
  understanding. Fuzzing dominated C (30 of 40), Java was hard for fuzzers (4 of 23).

## Teams, briefly

| Team | Bug finding | Validation | Notable for us |
|------|------------|------------|----------------|
| Atlanta | Three independent CRSs; MLLA walks harness to sink with agents | PoV, conservative SARIF | Role split, tool-grounded call graph, key conditions |
| Trail of Bits | Fuzzers plus LLM seeds, tree-sitter and code query | PoV-centric | Cheap models, 90 percent accuracy, $181 per point |
| Theori | LLM-first: Infer, per-function and chunked LLM sweeps, diff agent | Logprob score, then agent, then PoV | Two-phase filter, prompts with FP traps, candidate-centric |
| FuzzingBrain | 23 LLM strategies, reachability from LLVM/SVF and CodeQL | 3-model majority | Delta strategy "every changed function is a suspect" |
| Shellphish | 53 components, weighted votes over tools and LLMs | LLM judge | Lowest penalty |
| 42-b3yond-6ug | Classic fuzzing and analysis, LLM for seeds | LLM judge, PoV fallback | Best SARIF score |
| Lacrosse | DSPy, model escalation, voting | LLM judge | Crashed after 1,200 PoVs for one bug: budgets matter |

Theori's Infer run had a false positive rate it put at about 99.9 percent. The LLM sweep
exists because classic static analysis alone was unusable.

## Compared with our design

| Area | AIxCC best practice | Ours today | Verdict |
|------|--------------------|-----------|---------|
| Narrow agents per job | Yes, all teams | Stages, one hunter per family | Matches |
| Per-type knowledge in the judge's prompt | BCDA sanitiser-specific prompts | `knowledge/cwe/` per family | Matches |
| Forward search from entry points | MLLA | Map from sources to sinks | Matches, same blind spot |
| Map-independent sweep | Theori function and chunk sweeps | `skills/code-sweep/` | Built (P1) |
| Diff review | Theori diff agent, FuzzingBrain delta strategies | None | Gap: P2 |
| Judge external SARIF | Every team | Report-writer emits SARIF, cannot read it | Gap: P3 |
| Cheap score then deep read | Theori | Triage reads every group equally | Applied in this PR |
| Key conditions from entry to sink | BCDA | Pair check asks about guards, not path conditions | Applied in this PR |
| Proof before "true" | PoV | Pair-check line, no witness | Applied: witness for `confirmed` |
| Root-cause location rules | Theori prompts | Dedupe by file, line and CWE | Applied in this PR |
| Diverse second opinion | Ensembles, voting | Triage as second reader | Partly. P4 |
| Fixed benchmark run on every change | Atlanta daily CI | Golden samples, blind NodeGoat | Matches. P5 adds C and Java |

## Proposals

Applied in this PR: two-phase triage order, `trigger_conditions`, witness for
`confirmed`, root-cause location, cross-family traps, patch checklist for `fix`.

| Id | Proposal | Size |
|----|----------|------|
| P1 | Built as `skills/code-sweep/`. Sweep skill: a map-independent pass. `group_files.py` chunks related files by shared rare identifiers (Theori's method); a hunter-style agent per chunk lists actions, sinks, vulns and invariants; output is a normal candidates file with confidence `low`, so triage filters it | Medium |
| P2 | Delta mode: intake takes a diff, mapper and `select_flows.py` cut to flows touching changed lines, triage rejects pre-existing flaws (`knowledge/aixcc/delta-scan.md`) | Medium |
| P3 | `sarif_to_candidates.py` in report-writer: import another tool's SARIF as candidates, after a sanity check that each file and line exists | Small |
| P4 | Second opinion for high and critical findings: a backward (sink to entry) read by a different model or prompt, majority with triage | Small, rule only |
| P5 | AIxCC blind evaluation on a few challenge branches (`aixcc-blind-targets.md`) | Medium |
| P6 | Invariants field in the map: what each function assumes about its arguments, so a caller that breaks it becomes a lead | Small |

## Not taken

- Fuzzing, PoV generation, concolic and directed fuzzing: they run code.
- Logprob classifiers as a hard dependency: not every model exposes them. The k-sample
  vote in `candidate-validation.md` replaces them.
- Competition plumbing (bundles, time decay, cloud infrastructure).
