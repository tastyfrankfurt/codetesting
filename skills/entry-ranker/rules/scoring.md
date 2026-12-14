# Scoring

How `rank_entries.py` turns a route into numbers. Weights live in `scripts/weights.json`;
change them there, never in code, and say why in the review notes.

## Risk

| Part | Rule |
|------|------|
| Sink reach | Sum of `sink_kind` weights for the distinct kinds reached, capped at `sink_cap` |
| Where sinks come from | Map sinks and external calls inside the handler span (factor 1), inside one-hop callee spans (`callee_factor` 0.75), and the sink of any mapped flow whose path passes through the handler |
| Inputs | `input_per_param` per distinct parameter read, capped at `input_cap`; path parameters count |
| State change | `state_changing` when the method is POST, PUT, PATCH, DELETE or ALL |

Two mapper kinds are split so weights and payloads fit: an `http-response` sink whose
expression redirects becomes `redirect`, and a `sql-query` sink on a document store
(`$where`, `find`, `aggregate`, `collection`) becomes `nosql-query`.

Highest weights go to kinds where one request can run code or read anything:
`code-eval`, `os-command`, `download-exec` (5), then query and deserialisation kinds (4).

## Usage

`usage = 1.5 log2(1 + frontend refs) + 3 log2(1 + layout refs) + 3 log2(1 + log hits) + 1 if documented`

- Frontend refs: `href`, `action`, `fetch`, `axios`, `$.ajax`, router pushes that name the
  route's static prefix, in templates and client scripts, outside the route's own file.
- Layout refs: the same in files named like `layout`, `base`, `nav`, `header`: a link in a
  shared layout shows on every page, so it weighs more.
- Log hits: requests in the access log whose method and concrete path match the route.
- Logarithms stop one busy route from drowning every other signal.

## Exposure

| Level | Multiplier | Set when |
|-------|-----------|----------|
| public | 1.5 | No auth marker, or an explicit anonymous marker (`AllowAnonymous`, `permitAll`) |
| unknown | 1.2 | The handler could not be resolved |
| user | 1.0 | Auth-like middleware, decorator, app-wide `use(auth)` above the route, or an in-handler session check |
| admin | 0.6 | Admin or role marker (`isAdmin`, `PreAuthorize`, `RolesAllowed`) |

## Sort keys

`--by combined` (default), `--by usage`, `--by risk`. Ties break on combined, then file and line.
