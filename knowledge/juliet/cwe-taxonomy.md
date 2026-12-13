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

| Family folder (`knowledge/cwe/`) | Hunter | CWEs (C/C++ and Java unless marked) |
|--------------------------------|--------|-------------------------------------|
| `injection/` | injection | 78, 89 (J), 90, 643 (J), 134, 113 (J), 117 (J), 470 (J), 15, 114, 426, 427, 94, 95, 943, 1336 |
| `web-output/` | web-output | 79, 80, 81 (J), 83 (J), 601 (J), 614 (J), 539 (J), 1004, 942, 1021, 116, 693 |
| `path-and-files/` | path-and-files | 22, 23, 36, 377, 378 (J), 379, 59, 367, 73 |
| `memory-buffers/` | memory-buffers | 121, 122, 123, 124, 126, 127, 129 (J), 680, 785, 805, 806, 193 (J), 135, 170, 464, 120, 787, 125, 131, 242 |
| `memory-lifetime/` | memory-lifetime | 401, 415, 416, 457, 476, 590, 690, 761, 762, 763, 665, 824, 825, 843, 704, 562, 587, 588, 758, 822, 823 |
| `numeric/` | numeric | 190, 191, 194, 195, 196, 197, 369, 681, 839 |
| `crypto-and-secrets/` | crypto-and-secrets | 256, 259, 261 (J), 315 (J), 319, 321, 798, 325, 327, 328, 329 (J), 336, 338, 759, 760, 780, 523 (J), 208, 311, 312, 916, 522, 330 |
| `info-exposure/` | info-exposure | 200, 359, 209 (J), 210, 550, 14, 226, 244, 591, 532, 533, 534, 535, 526, 598 (J), 615 (J), 538 |
| `resource-and-errors/` | resource-and-errors | 252, 253, 390, 391, 396, 397, 248 (J), 755, 617, 400, 770, 789, 606, 674, 834, 835, 1333, 404, 459, 772, 775, 667, 764, 765, 832, 833 (J) |
| `concurrency/` | concurrency | 362, 366, 364, 479, 663, 828, 543 (J), 567 (J), 609 (J), 572 (J), 383 (J), 820, 821, 367 |
| `access-control/` | access-control | 284, 285, 306, 862, 863, 639, 566 (J), 250, 266, 269, 271, 272, 273, 732 |
| `auth-and-secrets/` | auth-and-secrets | 287, 288, 290, 307, 308, 521, 1391, 204, 620, 640, 384, 613, 352, 347, 345, 294, 346, 303 |
| `deserialization/` | deserialization | 502, 499 (J), 498 (J), 470 (J) when driven by data, 915, 1321, 611, 776 |
| `dead-code/` | dead-code (existing hunter) | 561, 563, 570, 571, 398, 478, 481, 482, 483, 484, 480, 467, 468, 469, 489, 628, 683, 685, 686, 687, 688 |
| `malicious-code/` | malicious-code (existing hunter) | 506, 510, 511, 912, 507 |
| `external-calls/` | external-calls (existing hunter) | 319, 494, 829, 918, 941, 295, 1104, 1327, plus any outbound call |

(J) marks Java-only Juliet coverage. Lists also hold CWEs beyond Juliet that share the
same sinks (for example 59, 502, 918). Each family file's "Juliet Cases Studied" section
says which ones Juliet actually exercises.

A CWE may appear in two families when it has two faces, for example CWE-319 is a crypto
issue (no TLS) and an external-calls fact (where traffic goes). Its knowledge lives in one
sub-file, owned by one family (`external-calls/cleartext-and-tls.md`), and the other
family's `index.md` references it. The hunter that owns the sink reports it. Triage
merges duplicates.

Each family folder holds an `index.md` (scope, sources, a Sub-files table mapping CWEs and
sink kinds to sub-files, and the Juliet cases) plus one sub-file per sub-topic. Rows whose
path starts with `../` point to a sub-file another family owns. Shared knowledge is never
copied.

## Writing order

Family files were written in priority order: first the families with the clearest
Juliet coverage and the ones the always-on hunters need, then the rest. Every family in
the table now has a knowledge folder.

| Priority | Families |
|----------|----------|
| 1 (first pass) | injection, memory-buffers, memory-lifetime, numeric, crypto-and-secrets, path-and-files, dead-code, malicious-code, external-calls |
| 2 (second pass) | web-output, info-exposure, resource-and-errors, access-control, deserialization |
| 3 (added) | concurrency, auth-and-secrets. Confirmed by the user on 2026-12-13 and brought to the same standard (language rows, mapper signatures, relay-app twins) |

CWE-566 moved from web-output to access-control in the second pass: it is an
authorisation flaw that only happens to use SQL, and access-control owns `objects.md`.
The third pass moved 366 and 364 from resource-and-errors to concurrency, and 620 from
access-control to auth-and-secrets. CWE-367 sits in two rows: path-and-files owns the
file knowledge, concurrency reviews it as a race.

The fourth pass (after the NodeGoat blind run, `evaluation/nodegoat/score.md`) placed the
CWEs the planner had been routing by guesswork: 94, 95, 943 (NoSQL) and 1336 into
injection; 116 and 693 (missing protection such as security headers) into web-output; 73
into path-and-files; 120 and 787 into memory-buffers; 208, 311, 312 (cleartext storage of
sensitive data) and 916 into crypto-and-secrets; 538 into info-exposure; 489 into
dead-code; 295 and 1104 (unmaintained or vulnerable third-party code) into external-calls.

The fifth pass (after the CASTLE blind run, `evaluation/castle/score.md`) placed the C
CWEs the mapper hinted but no family owned: 125 (out-of-bounds read, Top 25), 131 and 242
into memory-buffers; 704, 758, 763, 822, 823 and 825 (casts, undefined behaviour,
untrusted or expired pointers) into memory-lifetime; 522 and 330 into crypto-and-secrets;
628 and its children 683 to 688 (wrong arguments to a call) into dead-code, which owns
logic errors; 1327 (listening on all interfaces) into external-calls.

## Choosing hunters from the map

1. Collect every `cwe_hints` value on sources and sinks in the data-flow map.
2. Look each CWE up in the family table. Run each family that has at least one hit.
3. Always run dead-code, malicious-code and external-calls. They do not depend on taint.
4. A CWE not in the table goes to the closest family by sink kind, with a note in the
   hunter output so research can place it.
5. Run access-control and auth-and-secrets whenever the map has an entry point an
   outside caller can reach (`http-route`, `serverless`, `event`). Their findings are
   structural (a missing or weak check), so the mapper rarely leaves a CWE hint for them.

## CWE ids that change names

CWE renames entries over time. Juliet folder names reflect the 2012 to 2017 catalogue.
Match on the numeric id, never on the short name. Where a newer CWE replaces an old one
(for example CWE-23 and CWE-36 are children of CWE-22), the family lists both.
