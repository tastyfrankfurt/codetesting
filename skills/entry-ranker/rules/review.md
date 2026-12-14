# Reviewing the ranking

The scripts guess from text. Spend a few minutes on the top 10 rows before anything
downstream trusts them. Edit `<slug>-entry-ranking.json` in place and add a
`review_notes` string to every row you change.

## Checks per row

| Check | How | Fix |
|-------|-----|-----|
| Handler | Open `handler.file:line`. Is it the function the route calls? | Set `handler` to the right span |
| Auth | Look for app-wide middleware, router-level guards, framework config (Spring Security, `[Authorize]` on the class, Django `LOGIN_REQUIRED` middleware) | Set `auth` and `auth_evidence` |
| Admin checks | A `user` route that should be admin-only is an access-control lead, not a scoring fix | Leave `auth`, add a hunt-plan note for `access-control` |
| Parameters | Compare `params` with the handler body and the language file's Sources table | Add `{name, in}` items |
| Path | Router mounts, class-level `@RequestMapping`, blueprints and `include()` prefixes | Set the full `path` |
| Sinks | A sink two or more calls deep, or in a wrapper the map does not know | Add the sink id to `sink_ids` and its kind to `sink_kinds` |

Re-sort by hand if a change moves a row, and keep `rank` in step with the order.

## What not to do

- Do not drop rows. Low ranks are still hunted.
- Do not raise a route's score because you suspect a bug. Record the suspicion as a
  hunt-plan note and let the hunter prove it.
- Do not fetch logs or specs from a live system. Use only files the human supplies.
