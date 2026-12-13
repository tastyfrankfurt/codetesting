# False Positives

What AIxCC taught about precision, and the traps the finalists wrote into their prompts.
Part of `knowledge/aixcc/`. Family-specific traps stay in each `knowledge/cwe/<family>/`
sub-file; this file holds the ones that cut across families.

## Why precision won

The finals multiplied each team's score by an accuracy multiplier,
`AM = 1 - (1 - r)^4`, where `r` is the share of accurate submissions. At 90 percent it
barely bites; at 50 percent it costs about 6 percent of the score; at 40 percent about 13.
Theori had the highest score before penalties and finished third after the largest one.
Shellphish had the smallest penalty of all. Trail of Bits kept accuracy above 90 percent
and said that bundling proved, patched bugs mattered more than covering more CWEs.

For a human reader the multiplier is harsher: a report where half the findings are wrong
gets ignored. Prefer `likely` or `needs-human` to a `confirmed` you cannot witness.

## Strategies the finalists used

| Strategy | Who | Our form |
|----------|-----|----------|
| Say yes only with your own proof | Atlanta, Trail of Bits | `confirmed` needs a witness (`candidate-validation.md`) |
| Majority of three models | FuzzingBrain | Optional second opinion for high and critical findings |
| Weighted votes over tools and models | Shellphish | Two hunters naming the same line raise confidence; never add a CWE |
| Hold findings with no proof until evidence builds | Theori, FuzzingBrain | `needs-human` instead of `confirmed` |
| Sanity-check every reference first | Atlanta, Shellphish | File, function and line exist before judging |
| Dedupe by root cause | Every team | Same root-cause function and CWE is one finding |

Voting only helps when the voters differ. Three samples from one model at one prompt
share blind spots.

## Traps from the finalists' prompts

Theori's analysis prompts carried these warnings. Each is a false positive the model
made often enough to need a rule.

- **Looks like a classic pattern.** Code that resembles a textbook flaw is the most common
  false alarm. Check the actual implementation for a guarantee that prevents it.
- **Project idioms.** Projects have their own memory and error conventions (arena
  allocators, reference counts, length-prefixed strings) that make a pattern safe. Learn
  the idiom from other call sites before flagging one.
- **Unreachable from input.** A flaw in code the attacker's input cannot affect is not a
  finding. Trace back to an entry point first.
- **Length of the input itself.** Arithmetic on the real length of the received data
  rarely overflows in practice. Arithmetic on a length field decoded from the data does.
- **Configuration is not input.** A payload from server configuration, a build constant or
  an admin-only file is the Juliet goodG2B shape, unless the hunter shows an attacker
  writes it.
- **Simple wrappers.** Report the caller that passes bad data, not a thin wrapper that
  forwards it. Otherwise one flaw becomes several findings.
- **Assumed paths.** For lifetime flaws, an "it could be freed elsewhere" with no path is
  not a finding.

And two warnings that cut the other way, against false negatives:

- **Added validation can add the bug.** A change that adds a security check deserves more
  suspicion, not less. Read the check: off-by-one, wrong variable, check after use.
- **Error paths.** Compare new error handling with the other error paths in the same
  function. A path that returns without the cleanup or reset the others do is a lead.

## The harness trap

Atlanta skipped files whose path contained "fuzz" so it never patched test harnesses.
The organisers' paths used an "ossfuzz" prefix that broke the rule, found hours before
the deadline. The lesson for us: filters on paths (`test/`, `vendor/`, `examples/`) must
be listed in the run notes and checked against the real tree, because a wrong filter
hides findings silently.
