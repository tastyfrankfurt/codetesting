---
name: external-call-finder
description: Statically inventory every network call, URL, IP literal, disabled TLS check and fetching build step in a target, as leads for the external-calls and malicious-code hunters.
---

# External Call Finder

## When to use

Stage 03, by the external-calls hunter (always) and the malicious-code hunter (for
exfiltration and download-then-run leads). It catches calls the data-flow map missed,
especially in config, build and install files, which the mapper does not scan.

## Inputs

| Input | Where it comes from |
|-------|---------------------|
| Target root | `targets/<project>/`, read as text, never run |
| Expected domains | Setup's allowed domain list, passed as `--allow` (omit while setup is unanswered) |
| Data-flow map | `external_calls` and `flows`, to compare against |

## Steps

1. Run the scan:
   `python3 skills/external-call-finder/scripts/find_external.py targets/<project> --allow <domains> -o /tmp/<slug>-external.json`
2. **Reconcile with the map.** Every `calls` entry should match a map `external_calls`
   node by file and line. A call the map lacks is a lead: read it, then report it and add
   a note for the mapper. A map node the scan lacks is fine (the mapper read more code).
3. **Resolve destinations.** For each call, find where its URL or host comes from: a
   literal (match it to a `urls` entry), config, env var, or input. Input-controlled
   destinations are SSRF leads (CWE-918). Follow constants across files with
   `skills/hunter-kit/scripts/xref.py`.
4. **Read the tags.** They are leads, not verdicts:

| Tag | Meaning | Usual outcome |
|-----|---------|---------------|
| `plaintext` | `http`, `ftp` or `ws` scheme | CWE-319 if secrets or personal data travel |
| `ip-host`, `private`, `loopback` | Host is an IP literal | Unexpected unless documented; loopback is internal |
| `suspicious-host` | Paste site, tunnel, dynamic DNS, webhook, shortener | Read closely, hand to malicious-code |
| `unlisted` | Not in `--allow` | Flag as unexpected destination |
| `example`, `doc-uri` | Placeholder or XML namespace | Inventory at most, usually ignore |

5. **TLS and install hooks.** Every `tls_off` line is a candidate CWE-295 when it is on a
   call path; check it is not test-only. Every `install_hooks` line is a candidate
   CWE-494 or 829 and a lead for malicious-code.

## Knowledge to load

| File | Section | Why |
|------|---------|-----|
| `knowledge/cwe/external-calls/index.md`, then the sub-file for each tag (`cleartext-and-tls.md`, `ssrf.md`, `download-exec.md`, `inventory.md`) | Full files | Judge each lead |

## Output

A JSON inventory with `calls`, `urls`, `ips`, `tls_off` and `install_hooks`, each item with
file and line. It is a working file, not a findings file. The hunter turns it into
candidates.

## Scripts

| Script | Does | Never does |
|--------|------|------------|
| `scripts/find_external.py` | Text and regex scan, reusing `skills/dataflow-mapper/scripts/scan_lib.py` and its signatures | Resolve DNS, fetch a URL, or run target code |

New network APIs go into the mapper's `signatures/<lang>.json` as `http-request` or
`socket-connect` sinks, so both skills learn them at once.

## Pitfalls

- Treating every URL as a call. Licence headers, docs and namespaces are not calls.
- Missing computed destinations. A host built from fragments or decoded text never
  shows as a URL literal. The malicious-signals scan decodes those.
- Reporting test fixtures as production calls. Say which files ship.
