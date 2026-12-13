---
name: malicious-signals
description: Statically list intent signals for the malicious-code hunter (decoded obfuscated strings, decode-then-execute, time triggers, magic credentials, environment probes, persistence, listeners) without running target code.
---

# Malicious Signals

## When to use

Stage 03, by the malicious-code hunter, before it reads code. The data-flow map shows
where data goes; this scan shows the shapes that suggest intent, which the map does not
record. It covers all text files, including build, install and config files.

## Inputs

| Input | Where it comes from |
|-------|---------------------|
| Target root | `targets/<project>/`, read as text, never run |

## Steps

1. Run the scan:
   `python3 skills/malicious-signals/scripts/find_signals.py targets/<project> -o /tmp/<slug>-signals.json`
2. Read the signals by group. Each lists file, line and the code:

| Group | Lead for | Read next |
|-------|----------|-----------|
| `encoded` | Obfuscated payload or hidden host. Flags: `url`, `shell`, `exec-word`, `binary` | Where the decoded value goes |
| `decode-exec` | Decode then run (Unsafe Shape 5) | The whole function |
| `time-trigger` | Logic or time bomb (CWE-511) | What the guarded branch does |
| `magic-compare` | Backdoor credential or trapdoor (CWE-510) | Whether a normal check sits beside it |
| `env-probe` | Sandbox, debugger or CI evasion | What changes when the probe fires |
| `persistence` | Startup, cron, hook or key writes | Who triggers the write |
| `listener` | Hidden remote access (CWE-510) | Whether the port is documented |

3. For each lead, decide with `knowledge/cwe/malicious-code/index.md` and its sub-files (Unsafe
   Shapes, Safe Shapes, False Positive Traps). A signal alone is never a finding: it needs behaviour that
   acts against the user or operator, and evidence it is not documented or configurable.
4. Quote the decoded text from the scan output in `evidence`. Never decode by running
   target code, and never fetch a decoded URL.

## Knowledge to load

| File | Section | Why |
|------|---------|-----|
| `knowledge/cwe/malicious-code/index.md`, then `backdoors.md`, `triggers.md` or `payloads.md` by signal group | Full files | Judge each lead |

## Output

A JSON object with one list per group. It is a working file. The hunter turns confirmed
leads into candidates.

## Scripts

| Script | Does | Never does |
|--------|------|------------|
| `scripts/find_signals.py` | Regex scan, decodes base64, hex and char-code literals with the Python standard library | Import, evaluate or run target code, resolve or fetch hosts |

## Pitfalls

- Keyword verdicts. `backdoor` in a name, or base64 in an image data URI, means nothing
  until you read what the code does.
- Minified bundles and vendored code are full of encoded strings. Look for decode then
  execute or decode then network, not encoding alone.
- Juliet and other SAST corpora contain malicious code on purpose. Say so and move on.
- Missing multi-step decoding. If a decoded value is itself encoded, decode it again by
  hand with the same standard library calls and show each step.
