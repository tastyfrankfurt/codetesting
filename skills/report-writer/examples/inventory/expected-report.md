# SAST report: sample-webapp

## Summary

3 findings reported.

| Severity | Count |
|----------|-------|
| critical | 1 |
| high | 0 |
| medium | 0 |
| low | 0 |
| info | 2 |

Top risks:

1. **Base64 blob decoded and passed to exec()** (critical, `app/plugins/loader.py:44`)

## Scope

Reviewed `src/` (C) and `app/` (Python) at commit `abc1234`. Excluded: `vendor/`, `tests/`.

## Findings

No security findings.

## Suspected malicious code

### [mal-001] Base64 blob decoded and passed to exec()

| Field | Value |
|-------|-------|
| Severity | critical |
| Confidence | medium |
| Status | needs-human |
| CWE | [CWE-506](https://cwe.mitre.org/data/definitions/506.html) |
| Location | `app/plugins/loader.py:44` |
| Hunter | malicious-code |

**Evidence:** exec(base64.b64decode(BLOB)) runs code that is not visible in the source

**Why it matters:** Obfuscated execution with no business reason found, the owner must confirm intent

**Fix:** Remove the blob and the exec() call, then audit the commit that added them.

## Dead code

### [dead-001] Function never called

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | medium |
| Status | confirmed |
| CWE | [CWE-561](https://cwe.mitre.org/data/definitions/561.html) |
| Location | `src/legacy.c:5` |
| Hunter | dead-code |

**Evidence:** old_parser() has no callers and is listed in the map's unreached nodes

**Fix:** Delete old_parser().

## External call inventory

### [ext-001] Outbound HTTP call to a hard-coded host

| Field | Value |
|-------|-------|
| Severity | info |
| Confidence | high |
| Status | needs-human |
| CWE | n/a |
| Location | `src/update.c:15` |
| Hunter | external-calls |

**Evidence:** curl_easy_setopt(h, CURLOPT_URL, "http://updates.example.net/check")

**Why it matters:** Plain HTTP update check, owner should confirm the host is expected

**Fix:** No fix guidance recorded yet.

## Needs human review

- [mal-001] Base64 blob decoded and passed to exec() (`app/plugins/loader.py:44`)
- [ext-001] Outbound HTTP call to a hard-coded host (`src/update.c:15`)
