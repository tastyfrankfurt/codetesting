# Supported Harnesses

The workspace runs in five AI coding harnesses from one set of sources. Nothing is copied
per harness: each harness gets thin adapter files that point back to the source.

| Source of truth | What it holds | Adapters generated from it |
|-----------------|---------------|----------------------------|
| `AGENTS.md` | Layer 0 entry, triggers, routing | `CLAUDE.md` (imports it), `.gemini/settings.json` (loads it), `.github/copilot-instructions.md` (points to it) |
| `skills/<name>/SKILL.md` | Every skill | `.agents/skills/<name>/SKILL.md`, `.claude/skills/<name>/SKILL.md` |
| `shared/hunter-agent.md` | The hunter subagent | `.claude/agents/`, `.github/agents/`, `.gemini/agents/`, `.codex/agents/` |

After you add, rename or change the description of a skill, or edit `shared/hunter-agent.md`,
run `python3 tools/sync_adapters.py`. `tools/check_structure.py` fails when an adapter is stale.

## Harness matrix

Checked against each vendor's documentation in December 2026. Recheck when a harness
changes; the per-harness files say what to verify.

| Harness | Reads instructions from | Finds skills in | Hunter subagent file | Subagents | Runs `python3` |
|---------|------------------------|-----------------|----------------------|-----------|----------------|
| Claude Code | `CLAUDE.md` (imports `AGENTS.md`) | `.claude/skills/` | `.claude/agents/sast-hunter.md` | Yes, parallel | Yes |
| Codex CLI | `AGENTS.md` | `.agents/skills/` | `.codex/agents/sast-hunter.toml` | Yes, parallel, on by default | Yes, in its sandbox |
| Gemini CLI | `AGENTS.md` via `.gemini/settings.json` | `.agents/skills/` | `.gemini/agents/sast-hunter.md` | Yes, parallel, on by default | Yes, with approval |
| GitHub Copilot | `AGENTS.md`, `.github/copilot-instructions.md` | `.agents/skills/` | `.github/agents/sast-hunter.agent.md` | VS Code agent mode and CLI: yes | Agent mode, CLI, cloud agent: yes |
| Cursor | `AGENTS.md` | `.agents/skills/` | `.claude/agents/sast-hunter.md` | Yes, parallel | Yes, agent mode |

Copilot and Cursor also scan `.claude/skills/`, so they may list each skill twice under the
same name. Both copies point to the same source, so either one is correct.

## Choosing a hunt mode

`skills/hunt-orchestrator/rules/fan-out.md` picks the mode. In short:

| Situation | Mode |
|-----------|------|
| The harness can start the `sast-hunter` subagent several times at once | Parallel subagents |
| It can start one subagent at a time | Sequential subagents |
| No subagent tool, or the first start fails | Single agent: the lead runs each hunter itself, in turn |
| The surface cannot run `python3` (plain chat, Copilot code review) | Not supported: use agent mode or a CLI |

## Per-harness setup

| Harness | File |
|---------|------|
| Claude Code | `claude-code.md` |
| Codex CLI | `codex-cli.md` |
| Gemini CLI | `gemini-cli.md` |
| GitHub Copilot | `copilot.md` |
| Cursor | `cursor.md` |

## Sources

- Claude Code skills and subagents: https://code.claude.com/docs/en/skills
- Codex skills: https://learn.chatgpt.com/docs/build-skills
- Codex subagents: https://learn.chatgpt.com/codex/agent-configuration/subagents
- Gemini CLI skills: https://geminicli.com/docs/cli/skills/
- Gemini CLI subagents: https://github.com/google-gemini/gemini-cli/blob/main/docs/core/subagents.md
- Copilot skills: https://docs.github.com/en/copilot/concepts/agents/about-agent-skills
- Copilot instruction files: https://docs.github.com/en/copilot/reference/custom-instructions-support
- Copilot subagents in VS Code: https://code.visualstudio.com/docs/agents/subagents
- Copilot CLI custom agents: https://docs.github.com/en/copilot/concepts/agents/copilot-cli/about-custom-agents
- Cursor skills, subagents and rules: https://cursor.com/docs/skills, https://cursor.com/docs/subagents, https://cursor.com/docs/rules
