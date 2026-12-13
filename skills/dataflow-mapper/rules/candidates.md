# Rule: Confirming Candidates

Loaded at step 3. The seed marks lines by pattern. This rule decides which marks become
nodes, what `kind` each gets, and what the seed cannot see.

## For every seed node

1. Open the line. If the match is in a string, a comment, a test fixture or a name that
   merely contains the API (`my_open_door()`), delete the node.
2. Check the `kind` against `knowledge/juliet/source-sink-kinds.md`. Fix it if the seed
   guessed wrong (for example `open()` used to read config is `file-read` as a source and
   `file-path` as a sink only if the path can carry input).
3. Set `function` to the real enclosing function if the seed got it wrong. Non-Python
   spans come from brace matching and can be off near macros or raw strings.
4. Keep `expr` to the call itself, under 160 characters.

## Sources

| Question | Action |
|----------|--------|
| Is the value outside the program's control? | Keep. Trust levels are in the source kinds table |
| Is it a constant or a `boundary-value`? | Keep only if a numeric or memory sink uses it, per the kinds table |
| Is it second-order (`db-read`, `file-read` of data users wrote)? | Keep, and say so in `notes` if the writer is not in scope |
| Did a framework deliver it with no visible call (route parameters, bound models, `[FromQuery]`, `@RequestParam`, axum extractors)? | Add a node on the parameter line. The seed often misses these |
| Is it a `sensitive-field` (SSN, date of birth, card, bank, health)? | Keep, even when the same line also has a taint source. Delete name matches that are not data (`ssn_regex`). Add fields the name list missed |

A function parameter is not a source on its own. It becomes a hop in a flow once a caller
passes tainted data in.

## Sinks

- A sink node marks the operation, not the danger. Keep a sink even when its argument
  looks constant: the tracer decides. Delete only sinks that are clearly not that
  operation (`re.compile` is not `code-eval`).
- Project wrappers: if `run(cmd)` wraps `subprocess`, the sink node sits on the
  `subprocess` line. Calls to `run` are path hops, not extra sinks.
- `cwe_hints` on a sink come from `scripts/signatures/cwe-hints.json` for its kind. Add a
  more specific hint when the code shows it (for example `CWE-601` for a redirect).
- Database calls are `sql-query` for SQL and NoSQL alike (MongoDB `find`, `update`,
  `$where`). A regex run on input is `regex-test`, so ReDoS reaches resource-and-errors.

## Sanitisers

- Keep a sanitiser only if it constrains the value: an allowlist, a type conversion, a
  parameterised call, an encoding for the right context, or a canonicalise-then-check.
- A sanitiser is a node even when it is wrong for the sink. The tracer records whether it
  counts, see `rules/tracing.md`.
- Look-alikes in the language files' Sanitisers tables are not sanitisers. Delete them
  (for example `os.path.join` alone, `path.normalize` alone, regex strip of `<script>`).

## What the seed cannot see

Add these by reading the code, guided by the Flow idioms section of the language file:

| Gap | Where to look |
|-----|---------------|
| Framework routes not written as decorators | URLconf, route tables, `web.xml`, file-system routers (`pages/`, `app/`), serverless configs |
| Calls by name | Reflection, `getattr`, string dispatch tables, dependency injection |
| Hooks that run on install or import | `setup.py`, `package.json` scripts, `build.rs`, `init()`, static initialisers, `.pth` files |
| Sinks in non-code files | SQL in `.sql` or templates, shell in `Makefile`, Dockerfile `RUN curl` |
| Languages with no signature file | Seed by hand from `knowledge/languages/porting-guide.md` |

Record each addition the same way as a seed node: id, kind, file, line, function, expr,
cwe_hints. Continue each id series from the highest seed id.

## Entry points

Every entry point intake listed must be in `entry_points`. Valid `kind` values in use:
`cli`, `http-route`, `serverless`, `task`, `event`, `init`, `library-export`. A public API
of a library is an entry point: callers outside the target reach it.
