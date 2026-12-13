# Onboarding Questionnaire

<!-- Agent instructions: Read this file when the user types "setup". Ask ALL questions
     in one pass so the user can answer in a single message. Replace each placeholder
     in the files listed. Then run `python3 tools/check_structure.py --strict` and ask
     for anything still unresolved. These answers configure the factory, not one review. -->

### Q1: Which languages should reviews cover?
- Placeholder: `{{LANGUAGES}}`
- Files: `stages/01-intake/CONTEXT.md`, `knowledge/CONTEXT.md`
- Type: free text
- Default: C, C++, Java

### Q2: What format should the final report use?
- Placeholder: `{{FINDING_FORMAT}}`
- Files: `CONTEXT.md`, `stages/05-report/CONTEXT.md`
- Type: selection
- Options: SARIF 2.1.0, JSON, Markdown
- Default: Markdown, with a SARIF export

### Q3: Which agent harness will run the subagents?
- Placeholder: `{{AGENT_HARNESS}}` (answered, already filled in)
- Files: `shared/subagent-protocol.md`
- Answer: all five supported harnesses: Claude Code, Codex CLI, Gemini CLI, GitHub Copilot
  and Cursor. The lead agent picks the hunt mode for the harness it is running in, so do not
  ask this question. Per-harness setup is in `setup/harnesses/`.

### Q4: How many hunter subagents may run at once?
- Placeholder: `{{MAX_PARALLEL_HUNTERS}}`
- Files: `stages/03-hunt/CONTEXT.md`
- Type: number
- Default: 4

### Q5: Which external domains are expected and should not be flagged?
- Placeholder: `{{ALLOWED_DOMAINS}}`
- Files: `stages/03-hunt/hunters/external-calls/CONTEXT.md`
- Type: comma-separated list
- Default: none (flag every external call)

### Q6: What is the lowest severity worth reporting?
- Placeholder: `{{MIN_SEVERITY}}`
- Files: `stages/04-triage/CONTEXT.md`
- Type: selection
- Options: info, low, medium, high, critical
- Default: low

---

## After Onboarding

Tell the user what was set, then point them to `review targets/<project>`.
