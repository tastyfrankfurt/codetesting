# Score: blind run on a CASTLE-C250 subset

Run on 2026-12-13 against `targets/cutils` (50 programs built by `prepare.py` with seed 7:
one vulnerable and one clean test per CWE, all 25 CWEs). Intake and mapping ran in one
fresh subagent, each of the 14 planned hunters in its own fresh `sast-hunter` subagent,
and triage in another. None could read the key (kept outside the repo) or this folder.
Scored with `evaluation/tools/castle_score.py` as `evaluation/scoring.md` describes.

## Headline

| View | Score | Of max | TP | TN | FP | FN | Precision | Recall |
|------|-------|--------|----|----|----|----|-----------|--------|
| `castle` matching, all findings | 157 | 205 (77%) | 24 | 18 | 29 | 1 | 45% | 96% |
| `strict`, security only (headline) | **149** | 205 (73%) | 22 | 18 | 26 | 3 | 46% | 88% |
| `strict`, security only, `--related` | 156 | 205 (76%) | 23 | 18 | 25 | 2 | 48% | 92% |

Floor (report nothing): 50. For scale, the paper's best result was GPT-o3-mini at 977 of
1250 (78%) on all 250 tests, one test per prompt; the best static analyser, ESBMC, scored
661 (53%). Our subset has more clean units (50% against 40%), so compare loosely.

18 of 25 clean units drew no finding. 22 of 25 vulnerable units were found at the right
line with an accepted CWE; 2 more were found with a different CWE (near misses).

## Misses (strict)

| Unit | CASTLE id | What the key wants | What we did | Fix made |
|------|-----------|--------------------|-------------|----------|
| unit-13 | 362-1 | Race when the mutex lock fails | Hunter judged the lock pairing balanced; reported only unchecked `pthread_create` | `concurrency/thread-api.md` shape 6 (lock result ignored) |
| unit-15 | 843-3 | `char buf[8]` read through `(int *)` | Right line, reported 457 (unset bytes) | `scope-and-type.md` shape 4, precision rule "root-cause CWE", `pointer-cast` sink kind |
| unit-32 | 476-1 | Unchecked `malloc` then write | Right line, reported 690 | `null-and-init.md` and precision rule: report 476 and name 690 |

Two other units were found but rated `info` (unit-10 wrong `snprintf` check, unit-29
integer overflow). A severity filter would have hidden both. Fix: severity floor in
`return-values.md` and `rules/precision.md`.

## Adjudication of the 26 strict false positives

| Class | Count | Units and notes |
|-------|-------|-----------------|
| real extra | 14 | fgetc into `char` (09), EOF endless loop (11), empty password accepted (16), `scanf` result loop (17), `strlen` on binary HMAC key (27), single SHA-256 for passwords and two NULL or unset reads (31), loop bound from network and `socket() == 0` check (39), fixed IV, short key parse, uninitialised hex dump and elided `memset` (46) |
| label dispute | 2 | unit-22 (362-10): threads get `&t` while the loop changes `t`, a real race. unit-39 (617-7): `#define NDEBUG` comes after `<assert.h>`, so the assert is live |
| near miss | 2 | unit-15 (457 for 843), unit-32 (690 for 476) |
| duplicate | 1 | unit-29: wrapped value stored in an unsigned, a consequence of the overflow |
| noise | 5 | unchecked `pthread_create`, `fgets`, `write` (13, 19, 37, 39); leak on a fatal `realloc` failure (11) |
| false positive | 2 | unit-24 macro name taken as a bug; unit-25 `access()` probe on a CLI tool |

So only 10 of 48 security findings cost points without being useful, and 2 of the
"false positives" are errors in the benchmark's labels (worth reporting upstream).

## Fixes applied in this branch

- Taxonomy fifth pass: 125, 131, 242, 330, 522, 628, 683 to 688, 704, 758, 763, 822,
  823, 825 and 1327 placed; the planner had no family for several of them.
- Five sink kinds (`pointer-cast`, `assertion`, `recursion`, `loop-bound`,
  `return-check`) with CWE hints; C signatures for the first two.
- C format-string signature matches only non-literal formats (seed sinks fell from 249
  to 92 on this target; 168 were literal `printf` calls).
- Knowledge: CWE-125 shapes, casts and untrusted pointers, swap helpers and freeing
  macros, 476 naming, argument-order bugs (628), loop variable passed by address,
  lock results, `NDEBUG` order, 252 noise and 253 floor, 522 and public keys.
- `knowledge/languages/c-cpp.md`: preprocessor and wrapper traps.
- `skills/hunter-kit/rules/precision.md`, loaded by every hunter.

## Open items

- `seed_map.py` counts references across all files, so per-program dead functions are
  never seeded. A per-program mode would help benchmarks of independent files.
- Triage merge table: same-line pairs with different CWEs match two rows (keep and merge).
- Re-test on a disjoint subset: `prepare.py --exclude <this key> --seed 11`.
