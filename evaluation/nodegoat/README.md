# NodeGoat blind run

| File | What it is |
|------|------------|
| `score.md` | Results: matches, misses, extras, false positives, and the improvements they suggest |
| `answer-key.md` | Hidden files and the 21 documented vulnerabilities, written before the run |
| `prepare.sh` | Rebuilds the blind copy `targets/retireeasy` from the pinned NodeGoat commit |
| `report/report-01.md` to `report-10.md` | The Stage 05 Markdown report, split at headings |
| `report/retireeasy.sarif` | The Stage 05 SARIF 2.1.0 file (passes the OASIS schema), one result per line |
| `run/intake.md`, `run/dataflow-summary.md` | Stage 01 and 02 summaries |
| `run/hunt-plan.json`, `run/hunt-summary-0*.md` | Stage 03 plan and run summary |
| `run/triage.md`, `run/findings.json` | Stage 04 notes and the verified findings |

The full data-flow map and the per-hunter candidate files are not kept (too long for the
150-line rule). Run `prepare.sh` and the stages again to regenerate them.

The target is called RetireEasy in every output, because the blind copy was renamed.
File paths and line numbers in the outputs match upstream NodeGoat at the pinned commit.
