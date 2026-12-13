# External Calls

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Every place code reaches beyond the host, and the weaknesses that ride on it: cleartext
transmission (CWE-319), improper TLS validation (295), download of code without an
integrity check (494), inclusion of functionality from an untrusted control sphere
(829), unmaintained or vulnerable third-party components (1104), server-side request forgery (918) and JNDI or naming lookups (941 style
destinations). The external-calls hunter inventories all calls as `info`, then raises
the risky ones. Juliet has no dedicated family for this, but its `connect_socket`,
`connect_tcp` and `URLConnection` sources show exactly where code reaches out, and its
CWE-506 cases show outbound exfiltration.

## Sources

What decides the destination or payload:
- Literal URLs, hosts, IPs and ports in code, config, build files and container files.
- Destination built from input (`http-input`, `property-read`, `env-read`, `db-read`).
- Data sent: secrets, files, env vars, user records (track with the data-flow map).

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `inventory.md` | 1327 | http-request, socket-connect | Every outbound call, expected and unexpected destinations, listeners bound to all interfaces |
| `cleartext-and-tls.md` | 319, 295 | http-request, socket-connect | Plaintext transport and disabled certificate checks. Shared with crypto-and-secrets |
| `dependencies.md` | 1104 | none (manifest sweep) | Old, vulnerable or abandoned packages in manifests and lock files. Load whenever a manifest is in scope |
| `ssrf.md` | 918, 941 | http-request, socket-connect | Destinations chosen by input |
| `download-exec.md` | 494, 829 | download-exec | Fetch then run or load, build and install hooks. Shared with malicious-code |

## Juliet Cases Studied

Sources `connect_socket`, `listen_socket` (C) and `connect_tcp`, `listen_tcp`,
`URLConnection` (Java) across all injection, memory and numeric CWEs, which show the
outbound call idioms. CWE319_Cleartext_Tx_Sensitive_Info. CWE506 `email` and
`file_transfer_*` variants for exfiltration. CWE-494, 829, 918 and 295 have no Juliet
cases and come from CWE guidance.
