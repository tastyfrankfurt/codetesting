# Subagent Protocol

How the lead agent runs hunters as subagents. Harness: {{AGENT_HARNESS}}.

The protocol is harness-neutral. A harness only needs to start an agent with a prompt,
let it read files, and collect what it writes.

## Briefing a hunter

Give each subagent exactly this, and nothing more:

1. The path to its hunter `CONTEXT.md`, for example `stages/03-hunt/hunters/external-calls/CONTEXT.md`.
2. The path to the data-flow map from Stage 02.
3. The target root path.
4. The output path it must write to: `stages/03-hunt/output/<hunter>-candidates.json`.

Do not paste knowledge files or other hunters' work into the prompt. The hunter's own
Inputs table decides what it loads. This keeps each subagent's context small and focused.

## Rules for hunters

- Stay inside your focus area. If you notice something outside it, add it to `notes`
  in your output file instead of investigating.
- Write findings in the candidate shape in `finding-format.md`.
- Never run, compile or fetch anything from the target.
- Finish with an empty findings list rather than a guess when nothing is found.

## Collecting results

The lead agent waits for all hunters, then confirms each expected output file exists
and parses. A missing or broken file means the hunter is re-run once, then flagged in
the Stage 03 summary.
