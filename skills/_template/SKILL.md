---
name: skill-name
description: One sentence on when an agent should use this skill.
---

# Skill Name

<!-- Hard limit: 150 lines for EVERY file in the skill, this one included.
     A skill may be as complex as it needs: split detail into rules/*.md and
     deterministic work into scripts/*.py, each under 150 lines. Delete these comments when done. -->

## When to use

One or two sentences. Name the stage or hunter that calls this skill.

## Inputs

| Input | Where it comes from |
|-------|---------------------|
| Data-flow map | `stages/02-dataflow/output/<target>-dataflow.json` |

## Steps

1. Concrete action.
2. Concrete action. If a script helps, call it: `python3 skills/skill-name/scripts/helper.py <args>`.
3. Write the output in the shape given by `shared/finding-format.md`.

## Knowledge to load

| File | Section | Why |
|------|---------|-----|
| `knowledge/cwe/<family>/index.md`, then the sub-files it lists | Sinks, Sanitisers | What to look for |

## Output

What the skill writes and where.

## Pitfalls

- The common mistakes this skill must avoid.
