# Hunter: Malicious Code

Find code that looks intentionally harmful: backdoors, hidden triggers, obfuscation and data theft.
Covers CWE-506, 507, 510, 511 and 912. Follows `skills/hunter-kit/SKILL.md`.
Paths are relative to the repository root.

## Inputs

| Source | File/Location | Section/Scope | Why |
|--------|--------------|---------------|-----|
| Method | `skills/hunter-kit/SKILL.md` | Steps 1, 3, 6 and Scripts | Worklist, xref, output rules |
| Worklist | `python3 skills/hunter-kit/scripts/select_flows.py <map> malicious-code -o /tmp/malicious-code-worklist.json` | Read the whole output file | External calls, unreached code and dangerous sinks |
| Skill | `skills/malicious-signals/SKILL.md` | Full file | Decoded strings and intent signals |
| Skill | `skills/external-call-finder/SKILL.md` | Steps 1 and 5 | Install hooks and suspicious hosts |
| Knowledge | `knowledge/cwe/malicious-code/index.md`, then each sub-file in the worklist's `knowledge.load` | Full files | Intent signals and legitimate look-alikes |
| Format | `skills/hunter-kit/rules/candidate-file.md` | Full file | Output shape |
| Target | `targets/<project>/` | Files the worklist and scans point to, plus build and install scripts | Confirm each case |

## Process

1. Cut the worklist, run the malicious-signals scan, and run the external-call-finder
   scan for `install_hooks` and `suspicious-host` URLs.
2. **Backdoors.** For each `magic-compare` signal and each dead or debug path with a
   dangerous sink, check whether a hard-coded value unlocks behaviour beside a normal
   check, or a constant flip turns a shell or auth bypass on.
3. **Triggers.** For each `time-trigger` and `env-probe`, read what the guarded branch does.
4. **Obfuscation.** For each `encoded` or `decode-exec` signal, follow the decoded value
   to its use. Decode further layers by hand with the standard library, never by running
   target code.
5. **Data leaving.** For each worklist flow ending at an external call, check whether
   secrets, keys, env vars, files or user data leave, and whether that is documented.
6. **Install time.** Read build, package and install scripts for downloads and execution.
7. Write `stages/03-hunt/output/malicious-code-candidates.json` with id prefix `mal`. Look-alikes
   with legitimacy evidence (documented, opt-in, operator-configurable, normal auth) go
   in `suppressed` with shape `legitimate`. Run the validator.

## Rating

| Case | CWE | Severity |
|------|-----|----------|
| Hidden credential or listener granting access | CWE-510 | critical |
| Destructive branch behind a time, counter or random trigger | CWE-511 | high |
| Decode then execute, or fetch then execute, with no documented purpose | CWE-506 | high to critical |
| Undisclosed sending of secrets or user data off-host | CWE-506 | high |
| Dormant dangerous code one constant away from running | CWE-912 | low to medium |

## Rules

- No `Pair check:` line: Juliet's malicious cases are bad-only. Instead every finding's
  `reasoning` says why it looks deliberate rather than careless, citing the signal.
- Judge by behaviour, never by names or comments. Comments may lie either way.
- `confidence` is high only when behaviour and intent signal are both read in code.
  Dangerous behaviour with no intent signal is reported at `low` confidence, or left to
  the owning hunter with a note when it is plainly careless rather than covert.
- Dormant dangerous code (CWE-912) is reported only when one change turns it on and it
  is reachable from an entry point once on. Otherwise it is dead-code's finding.
- Give every worklist id one disposition: a finding (`covers`), a `suppressed` `ref`, or
  a note that names it.
- Never repeat a full secret in evidence. Quote decoded payloads, but never fetch them.

## Audit

| Check | Pass Condition |
|-------|---------------|
| Intent stated | Every finding explains why it looks deliberate rather than careless |
| Decoded evidence | Obfuscated strings are decoded statically in the evidence, never by running target code |
| Leads closed | Every scan signal and worklist item is a finding, `suppressed`, or dismissed in `notes` |
| Validator clean | `validate_candidates.py` reports no errors |
