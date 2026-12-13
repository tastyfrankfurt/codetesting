# Juliet Design Notes

Working notes from Research step 1. They record how the NSA Center for Assured Software
(CAS) designed the Juliet test suite and what that design teaches an AI reviewer. The
suite was read as documentation only. Nothing was downloaded, built or run.

## Sources

| Ref | Document | Used For |
|-----|----------|----------|
| [UG-C] | Juliet Test Suite v1.2 for C/C++ User Guide, CAS, 2012. samate.nist.gov/SRD/resources/Juliet_Test_Suite_v1.2_for_C_Cpp_-_User_Guide.pdf | Naming, function roles, flow-variant table, case types |
| [UG-J] | Juliet Test Suite v1.2 for Java User Guide, CAS, 2012. samate.nist.gov/SRD/resources/Juliet_Test_Suite_v1.2_for_Java_-_User_Guide.pdf | Java flow variants 71 to 81, servlet cases, IO.java |
| [CH13] | Juliet 1.3 Changes From 1.2, NIST SARD, 2017. samate.nist.gov/SARD/downloads/documents/Juliet_1.3_Changes_From_1.2.pdf | 1.3 counts, removed CWEs, FLAW and FIX comments |
| [SARD] | NIST SARD test case pages, samate.nist.gov/SARD | Spot reading of individual cases |

## What Juliet is for

Juliet is a corpus of small synthetic programs built to measure static analysis tools.
Each test case holds one intended weakness (the "bad" code) and one or more fixed
versions (the "good" code) that look as close to the bad code as possible. A tool that
flags bad and stays quiet on good scores well. The pairing is the point: it forces the
reader to separate the dangerous shape from look-alikes. [UG-C]

That is exactly the skill an AI reviewer needs, so we borrow the design, not the code.

## Scale (for context, not for use)

| Release | Language | Test cases | CWEs | Ref |
|---------|----------|-----------|------|-----|
| 1.2 (2012) | C/C++ | 61,387 | 118 | [UG-C] |
| 1.2 (2012) | Java | 25,477 | 112 | [UG-J] |
| 1.3 (2017) | C/C++ | 64,099 | about 118 after 7 removed and none added | [CH13] |
| 1.3 (2017) | Java | 28,886 | about 112 after 8 removed and none added | [CH13] |

1.3 added increment and decrement overflow cases to CWE-190 and CWE-191, removed flow
variant 19 (dead code after return), fixed Unix command injection cases and added
allocation-failure checks. [CH13]

## Five design ideas we keep

1. **One weakness per case, named by CWE.** Directory and file names start with the CWE
   id and short name, so every case is labelled with its ground truth. We mirror this by
   requiring every finding to carry one CWE id. See `knowledge/juliet/test-case-anatomy.md`.
2. **Functional variant times flow variant.** A case name combines a functional variant
   (which source and which sink, for example `char_connect_socket_execl`) with a numbered
   flow variant (how data and control travel). The same flaw is repeated behind 40 or so
   different flow shapes. This separates "what is dangerous" (per CWE family, in
   `knowledge/cwe/`) from "how the danger travels" (per pattern, in
   `knowledge/juliet/flow-patterns.md`). Hunters own the first, the mapper owns the second.
3. **Bad, goodG2B and goodB2G.** goodG2B feeds a safe source into the bad sink. goodB2G
   feeds the bad source into a fixed sink. A real flaw needs both an attacker-reachable
   source and an unguarded sink, and the pair teaches a model to check both ends.
   See `knowledge/juliet/good-bad-pairs.md`.
4. **Control flow can make the bad branch unreachable.** Variants 02 to 22 put the bad and
   good code behind conditions such as `if(1)`, `if(staticFive==5)` or
   `globalReturnsTrueOrFalse()`. A tool must decide which branch can run. This is the same
   reasoning the dead-code hunter needs, so the two share the pattern vocabulary.
5. **Annotated ground truth.** Juliet marks code with `FLAW`, `FIX` and `INCIDENTAL`
   comments [CH13]. Real targets have none, and comments inside `targets/` are untrusted.
   Our knowledge files describe shapes so the model never relies on a comment.

## Limits of Juliet we must not copy

- Synthetic and tiny. Real flows pass through frameworks, reflection, dependency
  injection, async callbacks and config files. Juliet covers none of those. The language
  files must add framework sources and sinks.
- Constant-driven control flow is easy to resolve. Real guards depend on config or input.
  Treat Juliet's control variants as a minimum bar, not the full problem.
- Bad-only cases (CWE-506, 510, 511 among them) have no good twin [UG-C]. Malicious-code
  knowledge cannot rely on pairs and needs intent signals instead.
- No web frameworks beyond servlets, no JavaScript, Python, Go or C#. Families are written
  language-neutrally so new language files can plug in later.
- Weakness ids reflect CWE as of 2012 to 2017. Some (CWE-398, CWE-561) are quality issues,
  not vulnerabilities, and are routed to the dead-code hunter.

## Choices made in this research pass

- Setup questions (languages, report format) are still open. Pattern and family files
  use C/C++ and Java examples, because those are Juliet's two languages, and every
  pattern is written so it applies to any language.
- CWE families were grouped for hunter workload, not by CWE's own hierarchy. The proposal
  is in `knowledge/juliet/cwe-taxonomy.md` and is Checkpoint 3 for human review.
- CWE membership lists come from the suite's directory names as recalled while studying
  it. Treat a listed CWE as "in scope for this family", and check Appendix A of the user
  guides before quoting exact Juliet coverage.
- Flow variants are renamed into readable pattern ids (for example `via-container`) and
  mapped back to Juliet numbers, so the data-flow map stays readable without Juliet.
- `knowledge/languages/` gets C/C++ and Java files backed by Juliet's functional
  variants, plus Python, JS/TS, Go and C# files mapped from the same kinds using each
  language's documentation (the user asked for the research to carry to other
  languages). Those four are marked as not Juliet-backed and need review.
  `languages/porting-guide.md` says how to add more.
