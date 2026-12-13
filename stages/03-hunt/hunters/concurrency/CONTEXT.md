# Hunter: Concurrency

Shared state touched by two paths with no ordering between them: race conditions and check-then-act on shared data or stored records (CWE-362, 366, 820, 821), unsafe singletons and lazy init (543, 609, 567), signal handler races and non-reentrant calls (364, 479, 663, 828), thread API misuse (572, 383), and file check-then-use (367, reviewed as a race). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review; the family itself is confirmed.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> concurrency -o /tmp/concurrency-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names, plus `entry_points` | Paths to read, what runs concurrently |
| Knowledge | `knowledge/cwe/concurrency/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like, per language |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths, plus files defining shared state | Confirm each path |

## Family checks

- **Find the concurrency model first.** Threaded server, async workers, several processes, background jobs, signal handlers. Say which one makes the race possible. No concurrency, no finding.
- **Shared state inventory.** Module globals, statics, singleton fields and caches written after start-up. Each write is a candidate; a read-only global is not.
- **Both sides.** Name the two paths and the interleaving. Juliet's bad cases always have two writers or a writer and a reader.
- **Stored-data races.** Read, decide, then write on DB rows or files (balances, stock, coupons, rate limits) is CWE-362 even in single-threaded code when several requests run at once.
- **Hand-offs.** Lock pairing and deadlock go to resource-and-errors (`locks.md`) as a note; file races are owned by path-and-files, so cross-reference any path-and-files finding instead of duplicating it.

## Pair check in this family

goodG2B: the state is local to one thread, request or task. goodB2G: the check and the act sit in one lock, one atomic operation or one transaction.

## Severity guide

| Case | Severity |
|------|----------|
| Race that bypasses auth, moves money or leaks another user's data | high |
| Signal handler race on heap pointers (double free, use after free) | high |
| Race that corrupts state or crashes the service | medium |
| Benign counter race, `run()` instead of `start()` with no security effect | low |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: globals and statics written in handlers (Go package-level maps, Java static and servlet fields, Rust `static mut`), `threading`, `go`, `Thread`, `Task.Run`, `pthread_create`, `signal` and `sigaction` registrations, and read-then-update DB code in the files the worklist touches. Most findings here come from this sweep.
3. Write `stages/03-hunt/output/concurrency-candidates.json` with id prefix `conc`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Two sides named | Every finding names both code paths and the shared location |
| Validator clean | `validate_candidates.py` reports no errors |
