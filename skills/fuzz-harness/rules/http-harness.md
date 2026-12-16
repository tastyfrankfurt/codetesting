# Completing an HTTP fuzz spec

`fuzz_plan.py` writes a draft. The runner only sends what the spec says, so the spec must
match how the app really reads each request. Read the handler and the app's setup code
(body parsers, session, CSRF) before editing.

## Plan-level fields

| Field | Set to |
|-------|--------|
| `base_url` | Left as a placeholder; the run passes `--base-url` |
| `session.login` | `{"method": "POST", "path": "/login", "encoding": "form", "fields": {"userName": "$FUZZ_USER", "password": "$FUZZ_PASS"}}`. A value starting with `$` is read from that environment variable |
| `health_path` | Optional. A cheap page that answers when the app is alive (default `/`) |
| `limits` | Keep the defaults unless the human asks; `timing_delay_s` is the sleep the timing payloads ask for |

## Spec fields

| Field | Check |
|-------|-------|
| `method`, `path` | Full path after router mounts; path parameters as `:name`, `<name>` or `{name}` |
| `encoding` | `query` for GET, `form` for urlencoded bodies, `json` when the app parses JSON (`express.json()`, `request.get_json()`, `@RequestBody`) |
| `params` | Every input the handler reads, with `in` = `query`, `body` or `path`, and a `base` value that passes validation, so the baseline reaches the sink |
| `payload_sets` | Keys of `scripts/payloads.json`. Add a set when the handler reaches a sink the map missed; keep `generic` |
| `hypotheses` | Leave as written; add a finding id here if triage links it to this route |
| `todo` | Empty it as you go; a spec with open todos is not ready to run |

## Getting the baseline right

The baseline request uses every `base` value. If it fails validation (400, redirect to
login, error page), every payload stops before the sink and nothing fires. Make the
baseline succeed first: correct the types, add required fields, fix the login. Fields that
reach `eval` or arithmetic need numeric bases: `fuzz_plan.py` keeps unknown fields numeric
when most siblings are, but check (NodeGoat's `roth` once got `"fz"` and the baseline threw).

## What the runner cannot do

- Fetch CSRF tokens. Turn CSRF off in the sandbox's config for the run, and say so in
  the results, or extend `http_fuzz.py` with a token step.
- See stored effects on another page (stored XSS, second-order injection). Add a second
  spec for the page that renders the stored value, with the same `hypotheses`.
- Multi-step flows (cart then checkout). Write a short custom harness that reuses
  `guard_lib.check_destination`, `guard_lib.opener` and `oracles.evaluate`.

## Adding payloads

Add to `scripts/payloads.json` under the sink kind. Every payload needs an oracle that
proves an effect the baseline does not show: a computed value, a canary token, a header,
a delay. No payload may delete, write outside temp, open a shell or reach a real host.
