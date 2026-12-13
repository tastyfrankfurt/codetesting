# Hunter: Access Control

Missing or broken checks on who may do what: improper access control and authorisation (CWE-284, 285), privilege handling (250, 266, 269, 272, 273) and logic that can be skipped (620, unverified password change). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

Knowledge gap: `knowledge/cwe/access-control/` is not written yet (taxonomy priority 2). Use the
interim table below and the shared sub-files listed in Inputs, and cap confidence at medium.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> access-control -o /tmp/access-control-worklist.json` | Read the whole output file | Flows, lone nodes and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Kinds | `knowledge/juliet/source-sink-kinds.md` | Sink kinds, Sanitiser kinds | Vocabulary until the family folder exists |
| Shared sub-files | `knowledge/cwe/malicious-code/backdoors.md` | Full file | Bypass credentials |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Interim knowledge

| Sink | Unsafe when | Real guard |
|------|-------------|------------|
| route without auth | HTTP routes, RPC handlers or admin actions with no authentication or role check where siblings have one | Decorator, middleware or explicit check on every path |
| object access | Record fetched by a request id with no ownership check (IDOR) | Query scoped to the current user, or ownership checked |
| privilege | Running as root, `setuid` without drop, drop without checking the result, privileged call after input parsing | Least privilege, checked drop, privileged step isolated |
| password change | Change or reset without the old password or a verified token | Old password or token verified first |

## Family checks

- **Compare siblings.** List every entry point from the map. A route that lacks the check its neighbours have is the strongest signal.
- **Check placement.** A check must run before the action on every path, including error and alternate content types. A check that only hides a UI element is not a guard.
- **Client-side trust.** Roles, prices or user ids taken from the request body or a cookie the client can edit.
- **Hand-offs.** Hard-coded bypass users or magic tokens go to malicious-code as a note.

## Pair check in this family

goodG2B: the action only touches public or caller-owned data. goodB2G: a role, ownership or auth check dominates the action.

## Severity guide

| Case | Severity |
|------|----------|
| Unauthenticated admin action or data of other users | critical |
| Authenticated user reaching another user's data | high |
| Privilege not dropped, local only | medium |
| Defence-in-depth gap | low |

## Process

1. Run hunter-kit steps 1 to 4, applying the Family checks at steps 3 and 4.
2. Step 5 sweep: route tables, decorators and middleware, and record lookups by id in the files the worklist touches.
3. Write `stages/03-hunt/output/access-control-candidates.json` with id prefix `acc`, then run the validator.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Worklist covered | Every flow and lone node id is in a finding's `flow` or `covers`, a `suppressed` `ref`, or a note |
| Safe variant ruled out | Every finding ends with the `Pair check:` line |
| Entry points compared | The output lists which entry points have and lack a check |
| Validator clean | `validate_candidates.py` reports no errors |
