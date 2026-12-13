# CASTLE-C250 blind runs

CASTLE (Dubniczky et al., 2025) is 250 small C programs: 25 CWEs, 6 vulnerable and 4 clean
tests each, with the vulnerable lines labelled. It is MIT-licensed and public, so a model
may have seen it in training; treat a high score as an upper bound. Background and
lessons: `research/output/castle-notes.md`. Method: `../scoring.md`. Result: `score.md`.

## Files

| File | Does |
|------|------|
| `prepare.py` | Downloads the dataset at a pinned commit, picks a seeded subset per CWE, blanks comments (line numbers kept), drops labelling strings, writes `targets/<slug>/unit-NN.c` in shuffled order and the key outside the repo |
| `score.md` | The first run: scores, misses, adjudication, fixes |
| `../tools/castle_score.py` | Scores a findings file against the key |

## Run it

```bash
python3 evaluation/castle/prepare.py --key /secure/place/castle-key.json   # 50 units
# Stages 01 to 04 on targets/cutils with fresh subagents, told not to read evaluation/,
# anything outside the repository, or the web.
python3 evaluation/tools/castle_score.py stages/04-triage/output/cutils-findings.json \
    --key /secure/place/castle-key.json --match strict --security-only
```

Use `--per-cwe-vuln 6 --per-cwe-clean 4` for the full set, and `--exclude <old key>` to
draw a disjoint subset when re-testing after fixes. The key path must be outside the
repository; the script refuses otherwise. Neutral slug and file names keep the benchmark
name out of the target. Each unit is its own program, so hunters treat files as units
(`skills/hunter-kit/rules/precision.md`, "Small targets").
