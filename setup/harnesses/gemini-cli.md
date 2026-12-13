# Setup: Gemini CLI

## Needs

- Gemini CLI, started at the repository root.
- `python3` 3.8 or later on the PATH.

## What loads

| Piece | File | How |
|-------|------|-----|
| Instructions | `AGENTS.md` | `.gemini/settings.json` sets `context.fileName` to `AGENTS.md` |
| Skills | `.agents/skills/<name>/SKILL.md` | Listed by description; Gemini asks before it activates one |
| Hunter subagent | `.gemini/agents/sast-hunter.md` | Local subagent, called by name or with `@sast-hunter` |

There is no `GEMINI.md` on purpose: the settings file points Gemini at `AGENTS.md`, so the
instructions stay in one place. If your user settings already set `context.fileName`, the
project setting wins inside this repository.

## Run a review

1. Put the code under `targets/<project>/`.
2. Type `setup` once, then `review targets/<project>`.
3. At Stage 03 the lead calls `sast-hunter` once per planned hunter with its brief.
   Gemini can run several at once.

## Hunt mode

Parallel subagents. Subagents are on by default (`experimental.enableAgents`). The agent
file allows 60 turns and 30 minutes per hunter, above the defaults of 30 and 10, because a
large worklist needs them.

## Check it works

- `/memory show` includes the text of `AGENTS.md`.
- `/skills` lists the skills and `/agents` lists `sast-hunter`.

## Limits

- Activating a skill and running a shell command each ask for approval. Approve
  `python3` for the session to keep the hunt moving.
- If `enableAgents` is false in your settings, the lead falls back to single-agent mode.
