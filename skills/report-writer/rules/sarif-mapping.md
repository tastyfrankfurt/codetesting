# SARIF 2.1.0 Mapping

How `scripts/to_sarif.py` maps the shared finding format onto SARIF 2.1.0 (OASIS standard,
schema `sarif-schema-2.1.0.json`, errata 01). One review is one `run`.

## Run level

| SARIF field | Value |
|-------------|-------|
| `tool.driver.name` / `version` | `codetesting-sast` / workspace skill version |
| `tool.driver.rules[]` | One rule per distinct CWE, or `SAST-<hunter>` when a finding has no CWE |
| `tool.driver.supportedTaxonomies` | `[{"name": "CWE"}]` when any finding has a CWE |
| `taxonomies[0]` | The CWE taxonomy (organization MITRE), one `taxa[]` entry per CWE used |
| `originalUriBaseIds.SRCROOT` | Only with `--srcroot`. Every location uses `uriBaseId: SRCROOT` |
| `columnKind` | `unicodeCodePoints` |

## Rule

| SARIF field | From |
|-------------|------|
| `id` | `CWE-<n>` or `SAST-<hunter>` |
| `shortDescription.text` | `cwe_name` if any finding gives it, else the first finding's `title` |
| `helpUri` | `https://cwe.mitre.org/data/definitions/<n>.html` |
| `relationships[]` | Links the rule to its CWE taxon (`kinds: ["superset"]`) |
| `defaultConfiguration.level` | Level of the worst severity among the rule's findings |
| `properties.tags` | `security`, `hunter/<hunter>`, `external/cwe/cwe-<n>` (GitHub convention) |
| `properties.security-severity` | `9.5` critical, `8.0` high, `5.5` medium, `3.0` low, omitted for info |

## Result

| SARIF field | From |
|-------------|------|
| `ruleId` / `ruleIndex` | The finding's rule and its index in `rules[]` |
| `level` | critical and high to `error`, medium to `warning`, low and info to `note` |
| `message.text` | `title`, then `evidence` |
| `locations[0]` | `file`, `line` (and `end_line` when present) |
| `taxa[]` | The finding's CWE |
| `codeFlows[0].threadFlows[0].locations[]` | The resolved data-flow path. Each step has `kinds` set to `source`, `step` or `sink` and a `message` from its note or map node |
| `partialFingerprints["codetestingFinding/v1"]` | Hash of rule, file and title, stable across line shifts |
| `properties` | `id`, `hunter`, `severity`, `confidence`, `status`, `fix`, `reasoning`, `merged_from`, `flow`, `verifier_notes` |
| `suppressions[]` | Only for `rejected` findings kept with `--include-rejected` |

`codeFlows` is written only when the path has two or more steps.

## Path resolution

1. A finding's own `flow_path` wins.
2. Otherwise its `flow` id is looked up in the data-flow map's `flows[]` and that `path` is used.
3. The first step is the source and the last the sink. Source and sink notes come from the
   map's node `kind` and `expr` when the step has no `note`.
4. Sanitisers listed on the flow are appended to the sink step's message.

## Consumers

- GitHub code scanning: upload with `github/codeql-action/upload-sarif`. It reads
  `security-severity`, the CWE tags and `partialFingerprints`.
- Azure DevOps, VS Code SARIF Viewer and most SAST dashboards read the file as is.
- `fixes[]` is not used: SARIF fixes need exact byte replacements, and our fix is prose, so it
  lives in `properties.fix`.
