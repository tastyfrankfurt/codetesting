# Setup: Cursor

## Needs

- Cursor in Agent mode (editor or CLI), with the repository root open.
- `python3` 3.8 or later on the PATH.

## What loads

| Piece | File | How |
|-------|------|-----|
| Instructions | `AGENTS.md` | Loaded natively from the project root |
| Skills | `.agents/skills/<name>/SKILL.md` | Applied when relevant, or attached with `/<name>` |
| Hunter subagent | `.claude/agents/sast-hunter.md` | Cursor reads `.claude/agents/`; started with its Task tool |

No `.cursor/rules/` file is needed: `AGENTS.md` already applies to every chat, and a rule
that repeated it would be a second copy. Add a rule only for something Cursor-specific.

## Run a review

1. Put the code under `targets/<project>/`.
2. Type `setup` once, then `review targets/<project>`.
3. At Stage 03 the lead starts `sast-hunter` once per planned hunter. Cursor sends several
   Task calls in one message, so they run at once.

## Hunt mode

Parallel subagents. Hunters share the checkout, which is safe here because each one
writes only its own `stages/03-hunt/output/<hunter>-candidates.json`.

## Check it works

- Cursor's settings list the skills from `.agents/skills/` under Skills.
- Typing `/sast-hunter` in Agent chat offers the subagent.

## Limits

- Cursor also scans `.claude/skills/`, so each skill may show twice. Both copies point to
  the same source.
- Terminal commands may need approval. Allow `python3` to keep the hunt moving.
