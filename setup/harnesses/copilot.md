# Setup: GitHub Copilot

## Needs

- One of: VS Code agent mode, Copilot CLI, or the Copilot cloud agent.
- `python3` 3.8 or later where the agent runs (your machine, or the cloud agent's runner).

Plain chat in Visual Studio, JetBrains or github.com, and Copilot code review, cannot run
`python3`, so they cannot run a review. Use one of the surfaces above.

## What loads

| Piece | File | How |
|-------|------|-----|
| Instructions | `AGENTS.md` | Loaded natively by VS Code agent mode, Copilot CLI and the cloud agent |
| Pointer | `.github/copilot-instructions.md` | Loaded by every Copilot surface; points to `AGENTS.md` |
| Skills | `.agents/skills/<name>/SKILL.md` | Loaded when relevant (Copilot also reads `.claude/skills/`) |
| Hunter subagent | `.github/agents/sast-hunter.agent.md` | Custom agent that the main agent can delegate to |

## Run a review

1. Put the code under `targets/<project>/`.
2. In agent mode or the CLI, type `setup` once, then `review targets/<project>`.
3. At Stage 03, if Copilot does not delegate on its own, say: "use the sast-hunter
   subagent for each planned hunter, with its brief from the hunt plan, in parallel".

## Hunt mode

| Surface | Mode |
|---------|------|
| VS Code agent mode | Parallel subagents |
| Copilot CLI | Parallel subagents |
| Cloud agent | Single agent unless it offers to delegate; the lead checks on the first hunter |

## Check it works

- VS Code: Chat: Open Customizations lists `sast-hunter` and the skills.
- CLI: asking "which custom agents and skills can you use?" names `sast-hunter` and the skills.

## Limits

- Running `python3` asks for approval in the terminal tool. Approve it for the session.
- In VS Code, turn on `chat.useAgentsMdFile` if your organization has turned it off.
