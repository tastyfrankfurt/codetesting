# Hunter: Injection

Untrusted data parsed as code or syntax: OS command (CWE-78), SQL (89), LDAP (90), XPath (643), NoSQL (943), format string (134), header and log splitting (113, 117), reflection and library loading by name (470, 114, 426, 427), settings control (15), and code eval or template injection (94, 95, 1336). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> injection -o /tmp/injection-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/injection/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Shell.** Any shell sink (`shell=True`, `sh -c`, `system`, `popen`, `Runtime.exec(String)`) fed by a non-constant part is bad unless an allowlist dominates it. Juliet CWE-78 has no B2G form: quoting helpers are weak, say so if one is the only guard.
- **Array exec.** Exec with an argument list and no shell is the B2G twin, unless the program itself interprets the argument (`find -exec`, `git --upload-pack`, `ssh` options). Report that as CWE-88 in a note.
- **SQL.** Concatenation, f-strings, `%` or `format` into `execute`, ORM `raw` or `extra` is bad. A prepared statement built by concatenation is still bad. Table and column names cannot be bound, so they need an allowlist.
- **NoSQL.** Input inside a MongoDB `$where`, `mapReduce` or `$function` string is code injection (943, or 95 if you prefer the eval view; pick one and say why). A filter value taken from a JSON body can be an operator object (`{"$ne": ""}`): bad unless cast to a string or number first. A URL-encoded parser with `extended: false` only yields strings, which is the G2B twin (`queries.md`).
- **Format string.** Data as the format argument (`printf(data)`, `String.format(data)`) is CWE-134. A fixed format with data as an argument is the B2G twin.
- **Header and log.** Data with CR or LF reaching `setHeader`, `addCookie` or a log call is CWE-113 or 117. Frameworks that reject newlines in headers are the B2G twin, check the version.
- **Eval and templates.** `eval`, `exec`, `new Function`, `render_template_string` or a template compiled from data is CWE-94 or 1336. Rendering a fixed template with data as context is the B2G twin.
- **By-name loading.** `Class.forName`, `getattr`, `dlsym`, `LoadLibrary`, `importlib` with data choose code. An allowlist map from id to class is the B2G twin.
- **Second order.** A `db-read` or `file-read` source is bad if another entry point can write that row or file with user data. Say which writer you found.

## Pair check in this family

A literal command or query is goodG2B even when it is concatenated. Type conversion (`int()`, `parseInt`, enum lookup) is a valid B2G guard for 78, 89 and 90 only when it rejects bad input before the sink.

## Severity guide

| Case | Severity |
|------|----------|
| Shell, eval or template injection from an unauthenticated entry point | critical |
| SQL injection, LDAP or XPath with data access | high, critical if unauthenticated and it dumps or bypasses auth |
| Format string in C or C++ | high |
| Header or log splitting, reflection with a narrow class set | low to medium |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: `subprocess`, `os.system`, `exec*`, `execute`, `raw`, `eval`, `printf`-family and logging calls in the files the worklist touches.
3. Write `stages/03-hunt/output/injection-candidates.json` with id prefix `inj`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Shell rule applied | No CWE-78 finding is suppressed on the strength of a quoting helper alone |
| Validator clean | `validate_candidates.py` reports no errors |
