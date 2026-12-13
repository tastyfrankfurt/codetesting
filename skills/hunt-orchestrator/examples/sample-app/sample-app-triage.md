# Triage notes: sample-app

MIN_SEVERITY is not configured (questionnaire default: low). ext-001 (info) is kept as an inventory row, per the dedupe rule.

## Verified findings

| Id | Status | Severity | Note |
|----|--------|----------|------|
| inj-001 | confirmed | critical | /ping command injection, shell.py:13 |
| inj-002 | confirmed | critical | /user SQL injection, db.py:11 |
| dead-002 | confirmed | low | /debug dead branch, would be critical CWE-78 if DEBUG flipped |
| dead-001 | confirmed | low | legacy_cleanup has no caller, rm -rf sink |
| cry-001 | likely | low | hard-coded API key (placeholder value) |
| ext-002 | needs-human | low (was medium) | file name and key sent to third party |
| ext-003 | needs-human | low | destination not in allow list (list unset) |
| ext-001 | confirmed | info | inventory: telemetry.example.com HTTPS call |

## Merges

None. All ten groups are single-candidate. Related groups rated together: g-001/g-002 (debug route) and g-006 to g-010 (telemetry).

## Rejections

- mal-002 (CWE-912): same line and flow as dead-002; no trigger, auth bypass or obfuscation, so intent is not established. Duplicate view.
- mal-001 (CWE-506): no concealment or trigger; telemetry looks ordinary. Data concern lives in ext-002, key in cry-001.

## Suppressions reviewed

All five hunter suppressions (flow-3, flow-4, snk-5, snk-7, flow-5) re-read and agreed. flow-4: safe_path resolves before is_relative_to (shell.py:17-18). No disagreements.

## Recurring false-positive patterns for knowledge/

- malicious-code candidates raised at low confidence on self-described telemetry or on dead debug code with no intent signal (seen twice): shape `legitimate`/leftover code, not CWE-506/912.
- Same line reported by dead-code (CWE-489) and malicious-code (CWE-912): keep the dead-code view unless a trigger or concealment exists.
