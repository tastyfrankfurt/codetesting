---
name: entry-ranker
description: Rank a web app's entry points (routes and handlers) by exposure, input surface, sink reach and usage hints, so hunters and fuzz harnesses start with the routes that matter most.
---

# Entry Ranker

## When to use

Stage 03, after the data-flow map exists and the target has `http-route` or `serverless`
entry points. The lead agent runs it before fanning out hunters; its top entries also feed
`skills/fuzz-harness/`. Static: reads the map and the target as text, never runs either.
Needs `python3` 3.8 or later, standard library.

## Inputs

| Input | Where it comes from |
|-------|---------------------|
| Data-flow map | `stages/02-dataflow/output/<slug>-dataflow.json` (a seed map also works, with fewer flows) |
| Target root | `targets/<project>/` |
| Access log (optional) | Combined or common log format from the human, never fetched |
| OpenAPI spec (optional) | JSON or YAML file in the target or from the human |

## Steps

1. **Rank.** Run:
   `python3 skills/entry-ranker/scripts/rank_entries.py stages/02-dataflow/output/<slug>-dataflow.json --target targets/<project> -o stages/03-hunt/output/<slug>-entry-ranking.json`
   Add `--access-log FILE` and `--openapi FILE` when the human supplies them. Use
   `--by usage` to answer "which routes are used most", `--by risk` for "which are most
   dangerous", default `combined` for both. It writes the JSON and a `.md` table.
2. **Review the top 10.** Load `rules/review.md` and correct what the regexes got wrong:
   auth level, handler, parameters, mount prefixes, global middleware. Edit the JSON
   rows in place and note every change in the row's `review_notes`.
3. **Hand over.** Add the top entries to the hunt plan notes, so `access-control` and
   `auth-and-secrets` read them first, and pass the ranking to `skills/fuzz-harness/`.
4. **Present** the Markdown table at the Stage 03 checkpoint. The human may reorder it.

## How the score works

`combined = (risk + usage) x exposure`, every part shown in the row. Detail and weights
are in `rules/scoring.md` and `scripts/weights.json`.

| Part | From |
|------|------|
| risk | Weighted sink kinds the handler reaches (own body, one call deep, mapped flows), inputs read, state change |
| usage | Frontend links and forms to the path, shared layout links, access-log hits, OpenAPI listing |
| exposure | public 1.5, unknown 1.2, user 1.0, admin 0.6, from middleware, decorators and in-handler checks |

## Knowledge to load

| File | Section | When |
|------|---------|------|
| `knowledge/cwe/access-control/routes.md` | Full file | Step 2, judging auth level |
| `knowledge/languages/<lang>.md` | Sources | Step 2, parameters the regexes missed |

## Output

| Artifact | Location |
|----------|----------|
| Ranking | `stages/03-hunt/output/<slug>-entry-ranking.json` |
| Table | `stages/03-hunt/output/<slug>-entry-ranking.md` |

## Scripts

| Script | Does |
|--------|------|
| `scripts/rank_entries.py` | Entry point: parse, resolve, score, sort, write JSON and Markdown |
| `scripts/route_lib.py` | Route registration parsing, auth level, parameters |
| `scripts/span_lib.py` | Definition index, handler and callee spans, sink sub-kinds (redirect, nosql-query) |
| `scripts/usage_lib.py` | Frontend references, access-log hits, OpenAPI paths |
| `scripts/test_rank.py` | Regression checks on `examples/shop-app` |

## Pitfalls

- Reading usage hints as traffic. Without a log they only say what the UI links to.
- Trusting "public". No auth marker found is not proof of no auth: check global
  middleware and framework config in step 2.
- Dropping low-ranked routes. Ranking orders work; every route still gets hunted.
