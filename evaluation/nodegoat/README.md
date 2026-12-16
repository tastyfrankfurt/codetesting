# NodeGoat blind run

Research input for the workspace: what a blind run on a known app found and missed, and
which knowledge and skill changes the misses led to.

| File | What it is |
|------|------------|
| `score.md` | Run 1: matches, misses, extras, false positives, and the fixes applied for each miss |
| `run2.md` | Run 2 on the same copy after the fixes, with the code sweep, both runs scored the CASTLE way |
| `key.json` | The answer key as scoring units for `evaluation/tools/app_score.py` |
| `answer-key.md` | Hidden files and the 21 documented vulnerabilities, written before the run |
| `entry-ranking.md` | Static entry-point ranking and fuzz plan from `skills/entry-ranker` and `skills/fuzz-harness` |
| `prepare.sh` | Rebuilds the blind copy `targets/retireeasy` from the pinned NodeGoat commit |

The run's report, SARIF and stage outputs are not kept. To repeat the run, execute
`prepare.sh` and follow Stages 01 to 05 on `targets/retireeasy`, then score the new
findings against `answer-key.md` and compare with `score.md`. The target is called
RetireEasy because the blind copy was renamed; its file paths and line numbers match
upstream NodeGoat at the pinned commit.
