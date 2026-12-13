# Data-flow map summary: portal-app

Languages: python

## Counts

| Section | Count | Kinds |
|---------|-------|-------|
| entry_points | 17 | http-route 16, cli 1 |
| sources | 15 | http-input 14, deserialised 1 |
| sinks | 13 | http-response 5, allocation 2, sql-query 2, credential-use 1, log-write 1, deserialise 1 |
| sanitisers | 5 | parameterise 2, encode 1, allowlist 1, range-check 1 |
| flows | 11 | direct 8, cross-file 3 |
| external_calls | 0 |  |
| unreached | 0 |  |

## Flows

| Id | Source | Sink | Pattern | Sanitisers | Confidence |
|----|--------|------|---------|------------|------------|
| flow-1 | http-input `app.py:23` | http-response `app.py:24` | direct | none | high |
| flow-2 | http-input `app.py:29` | http-response `app.py:30` | direct | encode | high |
| flow-3 | http-input `app.py:35` | http-response `app.py:35` | direct | none | high |
| flow-4 | http-input `app.py:40` | http-response `app.py:43` | direct | allowlist | high |
| flow-5 | http-input `app.py:49` | log-write `app.py:50` | direct | none | high |
| flow-6 | http-input `app.py:48` | http-response `app.py:54` | cross-file | none | high |
| flow-7 | http-input `app.py:90` | deserialise `app.py:90` | direct | none | high |
| flow-8 | http-input `app.py:61` | sql-query `store.py:20` | cross-file | parameterise | high |
| flow-9 | http-input `app.py:67` | sql-query `store.py:25` | cross-file | parameterise | high |
| flow-10 | http-input `app.py:116` | allocation `app.py:117` | direct | none | high |
| flow-11 | http-input `app.py:124` | allocation `app.py:125` | direct | range-check | high |

## Hunter hints

CWE-113 (10), CWE-117 (2), CWE-190 (4), CWE-209 (10), CWE-259 (1), CWE-362 (1), CWE-502 (2), CWE-532 (2), CWE-601 (10), CWE-639 (4), CWE-667 (1), CWE-789 (4), CWE-79 (10), CWE-798 (1), CWE-833 (1), CWE-89 (4)

## External calls

None found.

## Unreached

None.

## Notes and gaps

- db-read candidates in store.py dropped: no table writer from user input is in scope.
- src-8 and src-9 (coupon code) reach coupons.redeem and coupons.redeem_locked, which read and write module-level USED. No sink kind fits; the app runs with threaded=True (app.py:138). snk-14 is the lock redeem_locked uses.
- src-12 (webhook body and X-Sig header) reaches auth.verify_webhook (auth.py:21), whose result gates store.purge_orders (app.py:133). No sink kind fits.
- snk-1 app.secret_key literal signs Flask session cookies.
- Most routes carry @auth.login_required; admin_purge (app.py:75) and webhook (app.py:130) do not.
- make_response(bytes(buf)) at app.py:118 and 126 and redirect('/orders') at app.py:56 dropped as http-response sinks: no input reaches them.
