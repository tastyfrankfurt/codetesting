# Hunter: Sweep

Read one chunk of related files without the data-flow map, and report what the map missed.
Covers any CWE in the taxonomy; each finding names the family that owns it. Follows
`skills/code-sweep/rules/chunk-review.md`. Paths are relative to the repository root.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/code-sweep/rules/chunk-review.md` | Full file | What to read, what to write |
| Chunk | The `chunk` item of your brief: `<chunks file>#<chunk id>` | That chunk's entry only | Files to read and lines the map already holds |
| Families | `knowledge/juliet/cwe-taxonomy.md` | The family table | Owning family and CWE for each finding |
| Lookups | `python3 skills/hunter-kit/scripts/xref.py <target> <name>` | Per name | Callers and definitions found by a tool |
| Format | `skills/hunter-kit/rules/candidate-file.md` | Full file | Output shape |
| Target | `targets/<project>/` | The chunk's files | The code under review |

Do not load `knowledge/cwe/` files or other hunters. The data-flow map is read only for
`mapper:` notes, never as a worklist.

## Process

1. Open the chunks file and find your chunk. Read each of its files in full.
2. List actions, sinks and invariants per function, then check across functions
   (chunk-review.md, "Reading the chunk").
3. Drop sinks on `mapped_lines` and sinks whose input is trusted. Write the rest.
4. Write `stages/03-hunt/output/sweep-chunk-NN-candidates.json` (the brief's output path)
   with `hunter` set to `sweep-chunk-NN` and ids `swp-NN-001` upward.
5. Run `python3 skills/hunter-kit/scripts/validate_candidates.py <output> --map <map> --target <target>`
   and fix every error.

## Rules

- Recall is not evidence: every caller, definition and guard you cite was found with
  `xref.py` or grep.
- Never `high` confidence. Triage raises it after the family's pair check.
- Notes start with the owning hunter's folder name, or `mapper:` for a map gap.
- An empty chunk is fine: write no findings and a note naming what you read.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Whole chunk read | Every file of the chunk is named in a finding, a suppressed entry or a note |
| Not a re-run of the map | No finding sits on a `mapped_lines` line without a `mapper:` note saying why |
| Owner named | Every finding has `family` and a CWE that family lists |
| Validator clean | `validate_candidates.py` reports no errors |
