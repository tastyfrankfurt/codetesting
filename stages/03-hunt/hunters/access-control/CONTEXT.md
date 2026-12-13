# Hunter: Access Control

Missing or broken checks on who may do what: missing authentication or authorisation on entry points (CWE-306, 862, 863, 284, 285), records chosen by a request key with no ownership check (639, 566), and privilege handling and file permissions (250, 266, 269, 271, 272, 273, 732). Follows `skills/hunter-kit/SKILL.md`; this file adds the family checks.

Paths are relative to the repository root. The CWE grouping awaits human review.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Full file | Shared steps, scripts, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> access-control -o /tmp/access-control-worklist.json` | Read the whole output file | Flows, lone nodes, every entry point, and the knowledge to load |
| Data-flow map | `stages/02-dataflow/output/<target-slug>-dataflow.json` | Ids the worklist names | Paths to read |
| Knowledge | `knowledge/cwe/access-control/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | What bad and good look like, per language |
| Pairs | `knowledge/juliet/good-bad-pairs.md`, `skills/hunter-kit/rules/pair-verdict.md` | Decision method, full rule | Cut false positives |
| Target | `targets/<project>/` | Files on worklist paths | Confirm each path |

## Family checks

- **Compare siblings.** List every entry point from the map. A route that lacks the check its neighbours have is the strongest signal.
- **Check placement.** A check must run before the action on every path, including error and alternate content types. A check that only hides a UI element is not a guard.
- **Client-side trust.** Roles, prices or user ids taken from the request body or a cookie the client can edit.
- **IDOR.** A prepared statement keyed only by a request id is still 566: binding stops injection, not access. Look for the owner or tenant in the same query.
- **Hand-offs.** Hard-coded bypass users or magic tokens go to malicious-code as a note. Flaws in how login, sessions or tokens work go to auth-and-secrets.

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
