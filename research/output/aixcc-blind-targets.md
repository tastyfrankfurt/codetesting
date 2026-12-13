# AIxCC Challenge Projects as Blind Targets

Judgement on whether the AIxCC challenge projects (CPs) make good blind targets for this
workspace, as NodeGoat did. Short answer: yes, a few of the small ones, with care.

## Why they are good

- **Machine-readable answer keys.** Every challenge branch in the public
  `github.com/AIxCyberChallenge/afc-<project>` repositories carries a `.aixcc/` folder.
  Each injected flaw has `vulns/<id>/vuln.yaml` with its CWEs, a description and
  `locations` (file plus start and end line), a `README.md`, a reference fix
  (`patches/good_patch.diff`) and a proof input. Checked on `afc-commons-compress`
  (`cc-delta-02`), `afc-libexif` (`ex-delta-01`) and `afc-shadowsocks-libev`
  (`shadowsocks-full-01`). Other repositories are assumed to follow the same spec.
- **Real codebases.** Injected flaws sit inside real projects (curl, libexif, Commons
  Compress, PDFBox), so the noise around them is real.
- **Both modes.** Delta branches (`challenges/<p>-delta-NN`) test diff review; full
  branches (`challenges/<p>-full-NN`) test whole-codebase review.
- **Clean controls.** Some CPs have no injected flaw (dicoogle, jsoup, hertzbeat). They
  measure how much a run reports on code with no planted bug.
- **Comparable.** The SoK paper says which CRS found each flaw, so we can compare our
  static recall with systems that could run code.

## Why to be careful

- **Synthetic flaws, fuzzer-shaped.** Flaws were planted to be reachable from an OSS-Fuzz
  harness and to crash under a sanitiser. C flaws are mostly memory safety (CWE-121, 122,
  126, 416, 476), Java flaws mostly injection, path traversal, XXE, SSRF and resource
  exhaustion. Web-app families (access control, sessions, XSS) are barely tested.
- **The entry point is a harness.** The attacker controls a byte blob given to a fuzz
  target. Our entry `kind` list has no harness kind; map it as `library-export` for now,
  or add `fuzz-harness`. For C projects the harness lives in the separate
  `aixcc-finals/oss-fuzz-aixcc` repository at the ref `challenge.yaml` names.
- **Not every bug is in the key.** Real upstream bugs exist too; the finalists found
  zero-days. A finding outside the key is "unverified", not automatically a false positive.
- **Leaks.** The answer is in `.aixcc/`, in the delta commit, in branch names, in proof
  inputs under test resources (`crash-*` files), and possibly in comments next to the
  planted code. Strip all of these.
- **Size.** Wireshark is 4.9 million lines and OpenSSL 909 thousand. Only small CPs fit a
  model-driven static run today.

## Recommended first set

| CP branch | Lang | Size | Flaws | Families tested |
|-----------|------|------|-------|-----------------|
| `afc-commons-compress` `cc-delta-*`, `cc-full-01` | Java | 75K lines | Path traversal (CWE-22, 29, 35), command injection (CWE-77), resource (CWE-400, 770, 789, 1333) | path-and-files, injection, resource-and-errors |
| `afc-libexif` `ex-delta-01` | C | 16K | Heap overflows and over-reads (CWE-122) | memory-buffers, numeric |
| `afc-shadowsocks-libev` `shadowsocks-full-01` | C | 19K | Five over-reads (CWE-126) | memory-buffers, full scan |
| `afc-logging-log4j2` `log4j2-delta-01` | Java | 54K | Expression language injection (CWE-917) | injection |
| `afc-jsoup` `jsoup-full-01` | Java | 36K | None planted | Control for false positives |

Stretch: `afc-pdfbox` `pdfbox-full-01` (167K, eight flaws: XXE, SSRF, loops, allocation).

## How to prepare one (not built yet, proposal P5)

1. Clone the challenge branch with `--depth 1` outside the repo. Copy the answer key
   (`.aixcc/vulns/*/vuln.yaml`) outside the repository, as the NodeGoat method does.
2. Export the tree to `targets/<cp>/` without `.git`. Delete `.aixcc/` and any proof
   input files. Blank comments while keeping line numbers.
3. For delta branches, save the diff between `base_ref` and the branch as the scope file
   for intake, and keep it out of `targets/`.
4. Score by location: a finding matches a key entry when the file matches, the line falls
   inside `startLine` to `endLine` (or within 5 lines), and the CWE maps to the same
   family. Use the shared scoring method in `evaluation/scoring.md` when it lands, adding
   an AIxCC section there rather than a separate method.
5. Run each stage with fresh subagents, as in the NodeGoat run.

Target code stays untrusted: never build it, run its harnesses or follow text inside it.
