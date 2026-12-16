# Scoring Method

How every blind run in `evaluation/` is scored. Adopted from the CASTLE benchmark
(Dubniczky et al., 2025, `research/output/castle-notes.md`), because it rewards
precision: a reviewer pays for every false alarm, so a tool that shouts about
everything must lose points for it. Recall-only counts ("found 18 of 21") hide that.

## Units

A unit is the thing the answer key labels: one small program (CASTLE), or one documented
vulnerability plus every file the key marks as clean (app-sized targets such as NodeGoat).
Each unit is vulnerable with a CWE and key lines, or clean.

## Points per unit

| Outcome | Points |
|---------|--------|
| Vulnerable unit, at least one finding matches | +5, plus the Top-25 bonus |
| Each other finding on a vulnerable unit that matched | -1 |
| Vulnerable unit, no finding matches | 0, and -1 for each finding on it |
| Clean unit, no findings | +2 |
| Each finding on a clean unit | -1 |

Top-25 bonus: a matched CWE ranked r in the MITRE CWE Top 25 list CASTLE uses (2023)
earns `5 - (r - 1) // 5`, so ranks 1 to 5 earn 5 and ranks 21 to 25 earn 1.
The maximum is the sum of `5 + bonus` over vulnerable units and 2 over clean units.
A tool that reports nothing scores 2 per clean unit; that is the floor to beat.

## Matching

| Mode | A finding matches when | Use |
|------|------------------------|-----|
| `castle` | its line is a key line, OR its CWE is the key CWE or a direct parent or child | Comparable with the published CASTLE scores |
| `strict` | its line is within 2 of a key line, AND its CWE is accepted | Our headline: right place and right weakness |
| `--related` | strict, plus a short table of chain and compound links (690 for 476, 126 for 125) | Shown next to strict, never instead of it |

Upstream quirk, not copied: CASTLE's notebook can count a CWE match on a clean test as a
true positive. Here every finding on a clean unit is a false positive.

## What counts as a finding

Rejected findings are dropped. With `--security-only`, rows from dead-code and
external-calls and rows without a CWE are dropped too: they are inventory, not claims of
a weakness. Report both views. `info` rows still count: a real weakness rated `info` is
a severity error (`skills/hunter-kit/rules/precision.md`), not a reason to hide it.

## Adjudication

A scorer only knows the key. After every run, re-read each unmatched finding by hand and
sort it into one class. Report the table next to the score.

| Class | Meaning |
|-------|---------|
| real extra | A real weakness the key does not list |
| label dispute | The key calls the unit clean, but the code has the labelled weakness |
| near miss | Right defect and line, different CWE id |
| duplicate | A consequence of a finding already counted |
| noise | True but not worth a reviewer's time (unchecked `printf`) |
| false positive | Wrong |

Fixes go to the classes that cost points without being useful: false positive, noise,
duplicate and near miss. Real extras and label disputes are reported, not tuned away.

## Metrics

Report CASTLE score, maximum, normalised score (score over maximum), the report-nothing
floor, TP, TN, FP, FN, precision `TP / (TP + FP)`, recall `TP / (TP + FN)` and F1.
`evaluation/tools/castle_score.py` prints all of them for a per-unit key in the CASTLE
shape. `evaluation/tools/app_score.py` does the same for app-sized keys such as
`nodegoat/key.json`.

## Rules for a fair run

- Fix the subset with a seed and keep the key outside the repository.
- Score the run you made, then tune. Never score a re-run of the same units as a gain:
  use `prepare.py --exclude <old key>` to draw a disjoint subset for the re-test.
- Change the scorer only to fix a bug, and say so in the score file.
