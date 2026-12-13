# codetesting

Portable, model-agnostic skills and context for AI-driven static application security testing (SAST).

The workspace is scaffolded with the [Interpretable Context Methodology](https://github.com/RinDig/Interpretable-Context-Methodology): numbered stage folders carry the prompts, plain markdown files are the handoffs between stages, and each agent loads only the context its task needs.

## What it does

1. **Intake**: inventory the target codebase.
2. **Data flow**: map sources, sinks and the paths between them into one shared file.
3. **Hunt**: fan out focused subagents (one per CWE family, plus dead code, malicious code and external internet calls) that all read the shared map.
4. **Triage**: merge, verify and rate candidates.
5. **Report**: write the findings up.

The detection knowledge is distilled from studying how the NSA SARD Juliet test suite is designed (its CWE taxonomy, good and bad variants, and flow variants). The Juliet software itself is not run.

## Getting started

1. Put the code you want reviewed in `targets/` (it is git-ignored).
2. Open the repo with your AI agent. `AGENTS.md` is the entry point. Claude Code, Codex CLI, Gemini CLI, GitHub Copilot and Cursor are supported; see `setup/harnesses/` for each one.
3. Type `setup` once, then `review targets/<project>`.

## Rules for contributors

- Every file in the repo is 150 lines or fewer, Python helpers included. Skills can be as complex as they need, split across `SKILL.md`, `rules/` and `scripts/`.
- `CONTEXT.md` files: 80 lines max (the ICM routing limit).
- No em dashes. Plain English.
- Edit skills in `skills/` and the hunter subagent in `shared/hunter-agent.md` only. The per-harness copies in `.agents/`, `.claude/`, `.codex/`, `.gemini/` and `.github/agents/` are generated: run `python3 tools/sync_adapters.py`.
- Run `python3 tools/check_structure.py` before you push. It fails on stale adapters.
