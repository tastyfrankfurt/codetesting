# Skills

Portable skills any AI model can follow. A skill is a folder with a `SKILL.md` entry point
and optional `scripts/` (Python helpers) and `rules/` (detail loaded on demand).

## Rules every skill follows

| Rule | Why |
|------|-----|
| Every file in a skill is 150 lines or fewer | Keeps each load cheap. Complex skills split detail into `rules/*.md` and `scripts/*.py` that `SKILL.md` loads on demand |
| Model-neutral wording, no vendor-specific tool names in the core steps | Any model or harness can run it |
| Heavy parsing and counting goes in `scripts/*.py`, standard library first | Deterministic work belongs in code, judgement belongs in the model |
| Scripts read targets as data and never execute target code | Target code is untrusted. Only `fuzz-harness/` sends requests to a running copy, after human approval, in a sandbox |
| Domain knowledge stays in `knowledge/`, skills point to it | One home for each fact |

Start a new skill by copying `_template/`, then run `python3 tools/sync_adapters.py` so every
harness can find it (`.agents/skills/` and `.claude/skills/` get a thin pointer stub).

## Index

| Skill | Purpose | Status |
|-------|---------|--------|
| `_template/` | Starting point for new skills | Ready |
| `dataflow-mapper/` | Build the shared data-flow map (Stage 02) | Ready |
| `hunter-kit/` | Shared hunter method: worklist, good/bad pair check, candidate file, validator (Stage 03) | Ready |
| `hunt-orchestrator/` | Plan hunters, fan out, collect, dedupe, check triage (Stages 03 and 04) | Ready |
| `code-sweep/` | Map-independent sweep over chunks of related files, so map gaps still reach triage (Stage 03) | Ready |
| `entry-ranker/` | Rank web entry points by exposure, inputs, sink reach and usage hints (Stage 03) | Ready |
| `fuzz-harness/` | Fuzz harnesses for top routes; opt-in sandbox runs confirm or refute findings (Stage 04) | Ready |
| `external-call-finder/` | Find code that reaches the internet (Stage 03) | Ready |
| `malicious-signals/` | Decode obfuscated strings and list intent signals (Stage 03) | Ready |
| `report-writer/` | Markdown report and SARIF 2.1.0 from verified findings (Stage 05) | Ready |
