# NodeGoat: entry ranking and fuzz plan (static)

A worked example of `skills/entry-ranker/` and `skills/fuzz-harness/` on NodeGoat at the
pinned commit in `prepare.sh`. Input was the seed map only (no traced flows, no access
log), so sink reach comes from handler and one-hop callee spans. Line numbers match
upstream and `targets/retireeasy`.

Of the 21 answer-key items, 13 sit on the top 10 routes. The rest are app-wide config
(K08, K09, K12, K14, K16, K21) or on lower-ranked routes (K17, K18).

## Top 10 routes, `--by combined`

| # | Route | Auth | Inputs | Sink kinds | Score | Answer-key items (`answer-key.md`) |
|---|-------|------|--------|------------|-------|--------------------------------|
| 1 | `POST /login` | public | userName, password | credential-use, nosql-query, redirect | 21.75 | K03 log injection, K05 enumeration, K06 session fixation |
| 2 | `POST /signup` | public | email, userName, firstName, lastName, password | credential-use, nosql-query, regex-test | 21.0 | K07 weak password policy, K04 plaintext passwords |
| 3 | `POST /contributions` | user | preTax, afterTax, roth | code-eval, nosql-query | 17.38 | K01 `eval` of contribution fields |
| 4 | `POST /profile` | user | firstName, lastName, ssn, dob, address | nosql-query, regex-test | 17.25 | K19 ReDoS, K13 SSN stored in clear, K10 href XSS |
| 5 | `GET /` | public | - | nosql-query, redirect | 14.25 | - |
| 6 | `POST /benefits` | user | userId, benefitStartDate | nosql-query | 11.38 | K15 missing function-level access control |
| 7 | `GET /research` | user | symbol, url | http-request, http-response | 10.5 | K20 SSRF |
| 8 | `GET /logout` | public | - | redirect | 10.12 | - |
| 9 | `GET /allocations/:userId` | user | userId, threshold | nosql-query | 9.5 | K11 IDOR, K02 `$where` injection |
| 10 | `GET /profile` | user | - | nosql-query | 9.25 | K10 href XSS |

20 routes ranked; the router mount `use("/tutorial", ...)` was folded into the tutorial
routes' paths. `GET /learn` (K18 open redirect) ranked 18th: one input, `user` auth, and only
an inline redirect sink. `POST /memos` (K17 markdown XSS) ranked 17th, because the map has no
template-render sink for its output page. Both show why ranking orders work and never
drops a route.

## Fuzz plan for the top 5

`fuzz_plan.py --top 5` chose payload sets from the sink kinds above. For
`POST /contributions` the spec had inputs `preTax`, `afterTax` and `roth`, sets
`code-eval`, `nosql-query` and `generic`, and three hypotheses on the `eval` lines
`app/routes/contributions.js:32-34`. Its todos were the login (seeded test user from
`artifacts/db-reset.js`, passed as `$FUZZ_USER` and `$FUZZ_PASS`) and the body encoding
(urlencoded, so `form` stays). The `code-eval` payload `13*7919` should show `102947` on
the re-rendered contributions page. That is the strong `marker` oracle.

One false hypothesis came from name resolution: `getByUserId` is defined in several DAOs,
so the plan also listed `app/data/allocations-dao.js:29`. `rules/review.md` covers that
check.

## Live run (2026-12-16)

Approved by the human, run on their Linux machine in a Docker `--internal` network
(`mongo:4.4`, read-only `node:12-alpine`), seeded `user1` login, 308 requests. Every
expected item reproduced with a strong oracle:

| Item | Route and input | Oracle |
|------|-----------------|--------|
| K01 `eval` | `POST /contributions` preTax, afterTax, roth | marker: body was exactly `FZEVAL` |
| K02 `$where` | `GET /allocations/:userId` threshold | timing: 10.0s against 0.04s baseline |
| K18 open redirect | `GET /learn` url | location: `302` to `fuzz.invalid` |
| K20 SSRF | `GET /research` url | canary: sandbox listener received the token |
| K19 ReDoS | `POST /profile` bankRouting | timing, and the app hung until restarted |

Weak signals only (no bypass): login and signup `nosql-query` size diffs, because the
form parser does not nest bracket keys. No hits on `GET /`, `POST /benefits`, `GET /logout`.

The run exposed three runner problems, fixed since: the ReDoS hang made every later spec
look clean (timing payloads now run last, with a health probe and a `not-run` verdict),
`roth` got a non-numeric base so its baseline threw (numeric siblings now keep unknown
fields numeric), and a hang's elapsed time showed only the client timeout (now noted in
the evidence).
