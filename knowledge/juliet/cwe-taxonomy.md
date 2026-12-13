# CWE Taxonomy and Hunter Families

How Juliet organises weaknesses, and how this workspace groups them into hunter
families. Load this in Stage 03 to choose hunters from `cwe_hints`, and in research when
adding a family. The grouping is a proposal awaiting human review (Research Checkpoint 3).

## How Juliet organises CWEs

- One top-level folder per CWE: `CWE<id>_<Short_Name>`, for example
  `CWE121_Stack_Based_Buffer_Overflow`. The CWE is the ground truth label.
- Inside a CWE, cases are split by functional variant (source, sink and data type) and
  then by flow variant. Large CWEs are split into `s01`, `s02` ... subfolders.
- Juliet covers about 118 CWEs for C/C++ and about 112 for Java. Many are quality issues
  rather than vulnerabilities (CWE-398, 561, 563, 570, 571).
- Juliet's own CAS grouping placed CWEs into weakness classes such as buffer handling,
  injection, number handling, pointer and reference handling, error handling, resource
  management, authentication and access control, cryptography, information leaks,
  malicious logic, control flow management and code quality. Our families follow the
  same spirit, merged so that each hunter has one coherent set of sinks to know.

## Family table

| Family file (`knowledge/cwe/`) | Hunter | CWEs (C/C++ and Java unless marked) |
|--------------------------------|--------|-------------------------------------|
| `injection.md` | injection | 78, 89 (J), 90, 643 (J), 134, 113 (J), 117 (J), 470 (J), 15, 114, 426, 427 |
| `web-output.md` | web-output | 79, 80, 81, 83 (J), 601 (J), 614 (J), 539 (J), 566 (J) |
| `path-and-files.md` | path-and-files | 22, 23, 36, 377, 378 (J), 379, 59, 367 |
| `memory-buffers.md` | memory-buffers | 121, 122, 123, 124, 126, 127, 129 (J), 680, 785, 805, 806, 193 (J), 135, 170, 464 |
| `memory-lifetime.md` | memory-lifetime | 401, 415, 416, 457, 476, 590, 690, 761, 762, 665, 824, 843, 562, 587, 588 |
| `numeric.md` | numeric | 190, 191, 194, 195, 196, 197, 369, 681, 839 |
| `crypto-and-secrets.md` | crypto-and-secrets | 256, 259, 261 (J), 315 (J), 319, 321, 325, 327, 328, 329 (J), 336, 338, 759, 760, 780, 523 (J) |
| `info-exposure.md` | info-exposure | 200, 209 (J), 226, 244, 532 (J), 533, 534, 535, 526, 598 (J), 615 |
| `resource-and-errors.md` | resource-and-errors | 252, 253, 390, 391, 396, 397, 400, 404, 459, 667, 764, 765, 772, 775, 789, 833, 835, 606, 674, 366, 364, 617 |
| `access-control.md` | access-control | 272, 273, 284, 250, 266, 269, 620, 285 |
| `deserialization.md` | deserialization | 502, 499 (J), 470 (J) when driven by data |
| `dead-code.md` | dead-code (existing hunter) | 561, 563, 570, 571, 398, 478, 481, 482, 483, 484, 480, 467, 468, 469 |
| `malicious-code.md` | malicious-code (existing hunter) | 506, 510, 511, 912, 507 |
| `external-calls.md` | external-calls (existing hunter) | 319, 494, 829, 918, 941, plus any outbound call |

(J) marks Java-only Juliet coverage. Lists also hold CWEs beyond Juliet that share the
same sinks (for example 59, 502, 918). Each family file's "Juliet Cases Studied" section
says which ones Juliet actually exercises.

A CWE may appear in two families when it has two faces, for example CWE-319 is a crypto
issue (no TLS) and an external-calls fact (where traffic goes). The hunter that owns the
sink reports it. Triage merges duplicates.

## Writing order

Family files are written in priority order. This pass writes the ones with the clearest
Juliet coverage and the ones the existing hunters need. The rest stay on the Status table
in `knowledge/CONTEXT.md` until written.

| Priority | Families |
|----------|----------|
| 1 (this pass) | injection, memory-buffers, memory-lifetime, numeric, crypto-and-secrets, path-and-files, dead-code, malicious-code, external-calls |
| 2 (next pass) | web-output, info-exposure, resource-and-errors, access-control, deserialization |

## Choosing hunters from the map

1. Collect every `cwe_hints` value on sources and sinks in the data-flow map.
2. Look each CWE up in the family table. Run each family that has at least one hit.
3. Always run dead-code, malicious-code and external-calls. They do not depend on taint.
4. A CWE not in the table goes to the closest family by sink kind, with a note in the
   hunter output so research can place it.

## CWE ids that change names

CWE renames entries over time. Juliet folder names reflect the 2012 to 2017 catalogue.
Match on the numeric id, never on the short name. Where a newer CWE replaces an old one
(for example CWE-23 and CWE-36 are children of CWE-22), the family lists both.
