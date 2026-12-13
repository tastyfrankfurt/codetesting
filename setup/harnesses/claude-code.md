# Setup: Claude Code

## Needs

- Claude Code (CLI, desktop, IDE extension or web), started at the repository root.
- `python3` 3.8 or later on the PATH.

## What loads

| Piece | File | How |
|-------|------|-----|
| Instructions | `CLAUDE.md` | Loaded at start; it imports `AGENTS.md` with `@AGENTS.md` |
| Skills | `.claude/skills/<name>/SKILL.md` | Listed by description, loaded when relevant or with `/<name>` |
| Hunter subagent | `.claude/agents/sast-hunter.md` | Started by the lead agent with its Agent (Task) tool |

## Run a review

1. Put the code under `targets/<project>/`.
2. Type `setup` once, then `review targets/<project>`.
3. At Stage 03 the lead agent starts one `sast-hunter` subagent per planned hunter, with
   the four-line brief from `skills/hunt-orchestrator/rules/fan-out.md`. Several run at once.

## Hunt mode

Parallel subagents. The limit is `MAX_PARALLEL_HUNTERS` from setup (4 by default).

## Check it works

- `/agents` lists `sast-hunter`.
- Typing `/` lists `dataflow-mapper`, `hunt-orchestrator` and the rest.

## Limits

- Python runs through the Bash tool, so the first runs may ask for permission. Allow
  `python3 skills/*` and `python3 tools/*` for the project to stop the prompts.
