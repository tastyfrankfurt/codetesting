# Setup: Codex CLI

## Needs

- Codex CLI (or the Codex IDE extension), started at the repository root.
- `python3` 3.8 or later on the PATH.
- Sandbox mode `workspace-write` (the default for a trusted repo), so hunters can write
  their output files under `stages/`.

## What loads

| Piece | File | How |
|-------|------|-----|
| Instructions | `AGENTS.md` | Loaded natively from the repository root |
| Skills | `.agents/skills/<name>/SKILL.md` | Listed by description; pick one with `$` or `/skills` |
| Hunter subagent | `.codex/agents/sast-hunter.toml` | Custom agent; the lead spawns it per hunter |

## Run a review

1. Put the code under `targets/<project>/`.
2. Type `setup` once, then `review targets/<project>`.
3. At Stage 03, if Codex does not spawn on its own, say: "spawn one sast-hunter agent per
   planned hunter, each with its brief from the hunt plan". Codex waits for all of them.

## Hunt mode

Parallel subagents. Subagents are on by default (`agents.enabled`). To cap how many run at
once, set `agents.max_concurrent_threads_per_session` in `config.toml` to match
`MAX_PARALLEL_HUNTERS`.

## Check it works

- `/skills` lists `dataflow-mapper`, `hunt-orchestrator` and the rest.
- Asking "which custom agents can you spawn?" names `sast-hunter`.

## Limits

- A custom agent cannot loosen the parent's sandbox or approval policy. If hunters cannot
  write, fix the parent session's sandbox, not the agent file.
- If subagents are turned off in your config, the lead falls back to single-agent mode.
