# Evaluation

Blind runs of the full pipeline against known-vulnerable apps, scored against an answer key
built from the files the pipeline was not allowed to see.

| Target | Folder | Result |
|--------|--------|--------|
| OWASP NodeGoat (Node.js, Express, MongoDB) | `nodegoat/` | 18.5 of 21 documented vulnerabilities, 2 false positives in 52 findings |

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
6. Copy the outputs here. Long files go through `tools/split_md.py` and
   `tools/compact_json.py` so every file stays at 150 lines or fewer.

## Tools

| Tool | Does |
|------|------|
| `tools/strip_comments.js` | Blanks JS, HTML and swig comments in place, keeping line numbers (needs acorn) |
| `tools/split_md.py` | Splits a long Markdown report into parts of 150 lines or fewer, at headings |
| `tools/compact_json.py` | Rewrites JSON or SARIF one array element per line, still valid |
