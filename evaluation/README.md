# Evaluation

Blind runs of the full pipeline against known-vulnerable apps, scored against an answer key
built from the files the pipeline was not allowed to see.

| Target | Folder | Result |
|--------|--------|--------|
| OWASP NodeGoat (Node.js, Express, MongoDB) | `nodegoat/` | Run 1: 18.5 of 21 by hand, strict 129 of 196 (floor 70). Run 2 after fixes and the sweep: 20.5 of 21, 0 wrong, strict 89 (duplicates cost points) |
| CASTLE-C250 subset (50 small C programs, 25 CWEs) | `castle/` | CASTLE score 149 of 205 strict (floor 50); 22 of 25 found, 18 of 25 clean units silent |

Every run is scored with the precision-aware method in `scoring.md` (CASTLE score,
precision, recall, and a hand adjudication of every unmatched finding).

## How a blind run works

1. Clone the target outside the repo and list every file that names or explains its
   vulnerabilities: tutorials, READMEs, solution hints, test specs, code comments.
2. Build a stripped copy in `targets/<slug>/` without them. Blank comments rather than
   delete lines, so the answer key's line numbers fit both copies. Rename the project.
3. Write the answer key before the run, outside the repo, so no agent can read it.
4. Run Stage 01 to 05 with fresh subagents (one for intake and mapping, one per hunter,
   one for triage and report). Tell each one to read only this repository.
5. Score: match findings to key rows, then re-read every other finding by hand and sort it
   into real extra issue, inventory, run artifact or false positive.
6. Keep only what helps develop the workspace: the answer key, the score, the misses and
   the fixes they led to, and the script that rebuilds the blind copy. Raw run outputs can
   be regenerated and are not committed. If a report must be kept, page it with
   `skills/report-writer/scripts/page_output.py`.

## Tools

| Tool | Does |
|------|------|
| `tools/strip_comments.js` | Blanks JS, HTML and swig comments in place, keeping line numbers (needs acorn) |
| `tools/castle_score.py` | Scores findings against a per-unit key with the CASTLE method (`scoring.md`) |
| `tools/app_score.py` | The same method for app-sized targets: many key rows per file, every other file a clean unit |
