# Hunter: Path and Files

Untrusted data choosing a file or path: traversal (CWE-22, 23, 36), external control of a file name (73, placed here until the taxonomy lists it), insecure temp files (377, 378, 379), link following (59) and check-then-use races (367). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> path-and-files -o /tmp/path-and-files-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/path-and-files/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Join and open.** Input joined to a base and opened, sent, deleted or extracted with no canonical check is bad. Absolute input used whole is CWE-36.
- **Canonical check order.** The guard must resolve the path first, then compare. A `..` substring test before decoding or resolving is not the B2G twin.
- **Prefix test.** `str(resolved).startswith(base)` lets `/srv/files2` past `/srv/files`. Only separator-aware checks (`is_relative_to`, `commonpath`, base plus separator) count.
- **Archive entries.** Zip or tar entry names written without a canonical check are zip slip (CWE-22).
- **Temp files.** `mktemp`, `tmpnam` or a fixed name in a shared directory is CWE-377. `mkstemp`, `NamedTemporaryFile` and `tmpfile()` are the B2G twin.
- **Race.** `access`, `exists` or `stat` followed by open on the same name is CWE-367. Opening with flags that fail if the file exists is the B2G twin.

## Pair check in this family

A file name from a constant or an allowlist reaching the same open call is goodG2B. `basename` stops traversal but may still overwrite a file in the base directory: say so.

## Severity guide

| Case | Severity |
|------|----------|
| Arbitrary write or delete | high, critical if it reaches code or config |
| Arbitrary read of secrets from an unauthenticated route | high |
| Read limited to a data directory | medium |
| Temp file or race needing local access | low to medium |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: `open`, `send_file`, `remove`, `rename`, `extractall`, `File(...)`, `fopen` and temp file calls in the files the worklist touches.
3. Write `stages/03-hunt/output/path-and-files-candidates.json` with id prefix `pth`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Guard order checked | Every suppressed goodB2G names the resolve and compare lines in order |
| Validator clean | `validate_candidates.py` reports no errors |
