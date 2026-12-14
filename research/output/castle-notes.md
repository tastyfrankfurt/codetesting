# CASTLE Benchmark: Design Notes and Lessons

Sources: Dubniczky, Horvát, Bisztray, Ferrag, Cordeiro, Tihanyi, "CASTLE: Benchmarking
Dataset for Static Code Analyzers and LLMs towards CWE Detection" (arXiv 2503.09433,
TASE 2025); github.com/CASTLE-Benchmark/CASTLE-Benchmark (dataset v1.3, commit
0f11051) and CASTLE-Source (wrappers, scoring notebook). Read as text; nothing was run.

## What it is

- 250 hand-written, compilable C programs (7 to 164 lines, 42 on average), 25 CWEs with
  6 vulnerable and 4 clean tests each. Each vulnerable test holds exactly one weakness.
- CWEs: 22, 78, 89, 125, 134, 190, 253, 327, 362, 369, 401, 415, 416, 476, 522, 617,
  628, 674, 761, 770, 787, 798, 822, 835, 843. Mostly MITRE Top 25 plus C-specific ones.
- Each file starts with a YAML header (name, compile line, vulnerable, description,
  cwe) and marks vulnerable lines with `// {!LINE}`; the parsed JSON strips both.
  Lines in the JSON count from the stripped code. 92 tests label more than one line.
- Clean tests are near twins of vulnerable ones, the same role Juliet's good functions
  play (`knowledge/juliet/good-bad-pairs.md`), but written as whole programs.

## The CASTLE score

Per test: +5 for finding the labelled weakness, +2 for silence on a clean test, -1 for
every other finding, 0 for a miss, plus a Top-25 bonus of 1 to 5 by rank. Max 1250.
Matching in the notebook is lenient: a finding matches on the labelled line OR on the
CWE, its direct parents or its children (`cwe-collection.yaml`). Findings with low
severity labels are filtered first. Our adoption and its changes: `evaluation/scoring.md`.

## Published results (TP, FP, score)

| Tool | TP | FP | Score |
|------|----|----|-------|
| GPT-o3-mini | 126 | 73 | 977 (best) |
| o1 | 128 | 90 | 962 |
| DeepSeek R1 | 148 | 166 | 956 |
| GPT-4o | 136 | 116 | 954 |
| ESBMC (bounded model checker) | 53 | 32 | 661 (best non-LLM) |
| CodeQL | 45 | 49 | 634 (best SAST) |
| Small 7B to 9B models | 30 to 83 | 76 to 337 | 417 to 521 |
| Splint, CodeThreat | 23, 24 | 1027, 1101 | -598, -692 |

## Lessons for this workspace

1. **Precision decides the ranking.** DeepSeek R1 found the most but placed third: 166
   false alarms. Two classic tools scored below zero. Our NodeGoat score counted recall
   only, so the workspace adopts the CASTLE score (`evaluation/scoring.md`) and a
   precision rule for hunters (`skills/hunter-kit/rules/precision.md`).
2. **Reasoning beats pattern matching on short code.** LLMs found 2 to 3 times what
   SAST tools found, and the reasoning models had the fewest false alarms. The paper
   reports accuracy falling as code grows. Our map-then-hunt split exists to keep each
   hunter's reading short; CASTLE supports that design.
3. **Formal tools and LLMs are complementary.** ESBMC plus CodeQL beat either alone.
   Model checkers are near-silent on false alarms for memory safety but blind to SQL
   injection or weak crypto. A future skill could hand memory-safety candidates to a
   bounded model checker for confirmation where one is installed.
4. **Many C weaknesses have no taint.** 617, 628, 674, 835, 843, 369, 253 and most
   lifetime bugs come from constants, casts and control flow. A taint-first map routes
   them poorly; hence the new sink kinds and the small-target sweep rule.
5. **The traps are preprocessor and helper tricks.** `#define false 1`, `NDEBUG` order,
   exit-on-failure wrappers, pointer swap helpers named `f`, misleading names such as
   `safeFree`. Collected in `knowledge/languages/c-cpp.md`.
6. **CWE naming matters to a scorer.** The right bug filed as 690 or 457 scores as a miss
   plus a false alarm. Report the root-cause base CWE (precision rule table).
7. **Labels are not perfect.** Our run found two clean tests that hold the weakness
   (362-10 race on `&t`, 617-7 `NDEBUG` after the include). Adjudicate every run.

## Caveats

- Public since early 2025 and MIT-licensed: models may have trained on it. Blind runs
  rename files, blank comments and hide the key, which removes cues, not memory.
- Single-file programs with `main`; no build systems, no libraries of first-party code,
  so cross-file and framework flows are untested. Pair it with app-sized targets.
