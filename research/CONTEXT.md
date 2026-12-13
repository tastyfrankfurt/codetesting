# Research: Build SAST Knowledge From Juliet

Study how the NSA SARD Juliet test suite is designed and turn what it teaches into the
reference files under `knowledge/`. The Juliet software is not run or benchmarked. We read
its documentation and sample cases to understand intent.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Juliet documentation | NIST SARD site and the suite's user guide | Test case design, naming, flow variants | The intent behind the suite |
| Juliet sample cases | A handful of cases per CWE family, read as text | Bad, good-source and good-sink functions | Concrete shapes of each pattern |
| Knowledge rules | `../knowledge/CONTEXT.md` | "File rules" | Headings and size limits for output files |
| AIxCC study | `output/aixcc-notes.md` | Sources, proposals | Method knowledge in `../knowledge/aixcc/`, built the same way (read, not run) |

## Process

1. Summarise how Juliet is organised: CWE grouping, file naming, the bad function and its
   good variants, and what "flow variant" means. Save to `output/juliet-design-notes.md`.
2. Catalogue the flow variants as a pattern vocabulary (for example direct, cross-function,
   cross-file, via-container, via-global, guarded-by-constant) with a one-line description each.
3. Propose CWE families that group well for hunters (for example injection, memory safety,
   numeric errors, crypto and secrets, resource handling). Note which CWEs fall in each.
4. For each family, study sample cases and draft `knowledge/cwe/<family>/` (an `index.md` plus sub-files) using the
   standard headings.
5. Write `knowledge/juliet/flow-patterns.md` and `knowledge/juliet/test-case-anatomy.md`.
6. Update the Status table in `knowledge/CONTEXT.md`.

## Checkpoints

| After Step | Agent Presents | Human Decides |
|------------|---------------|---------------|
| 1 | Design notes | Confirm the reading of Juliet's intent |
| 3 | Proposed CWE families | Approve, merge or split families |

## Audit

| Check | Pass Condition |
|-------|---------------|
| Pattern over example | Every unsafe shape lists the flow patterns it can appear behind |
| Good variants covered | Every family file says what a safe version looks like |
| Size | Every knowledge file is 150 lines or fewer |
| Sources | Design notes cite the Juliet documentation they rely on |

## Outputs

| Artifact | Location | Format |
|----------|----------|--------|
| Design notes | `output/juliet-design-notes.md` | Markdown working notes |
| Knowledge files | `../knowledge/juliet/`, `../knowledge/cwe/` | Markdown, standard headings |
