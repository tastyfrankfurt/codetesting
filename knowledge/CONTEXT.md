# SAST Knowledge

Layer 3 reference material distilled from studying how the NSA SARD Juliet test suite is
designed. Languages in scope: {{LANGUAGES}}. Built and maintained through `research/CONTEXT.md`.

Agents load single files from here, never the whole folder.

## Layout

| Folder | Holds | Loaded By |
|--------|-------|-----------|
| `juliet/` | How Juliet structures a test case: CWE grouping, bad and good variants, flow-variant patterns | Stage 02 mapper, research |
| `cwe/` | One file per CWE family: sources, sinks, sanitisers, safe and unsafe shapes, common false positives | The matching hunter only |
| `languages/` | One file per language: source and sink APIs, idioms that hide flows | Stage 02 mapper, hunters that need it |

## File rules

- 150 lines or fewer per file. Split rather than grow.
- Each `cwe/` file uses the same headings: Scope, Sources, Sinks, Sanitisers, Unsafe Shapes,
  Safe Shapes, False Positive Traps, Juliet Cases Studied.
- Teach the pattern, not a single example. Each pattern lists the flow shapes it can hide behind.

## Status

| File | Status |
|------|--------|
| `juliet/*` | Not written yet. First research task. |
| `cwe/*` | Not written yet. Families decided during research. |
| `languages/*` | Not written yet. |
