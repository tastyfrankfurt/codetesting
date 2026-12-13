# Code Testing Workspace

Routes each task to the stage or resource that owns it.

## Task Routing

| Task Type | Go To | Description |
|-----------|-------|-------------|
| Intake | `stages/01-intake/CONTEXT.md` | Inventory languages, files, frameworks and entry points |
| Data-flow mapping | `stages/02-dataflow/CONTEXT.md` | Build the shared map of sources, sinks and the paths between them |
| Hunting | `stages/03-hunt/CONTEXT.md` | Pick hunters from the map and run each one as a focused subagent |
| Triage | `stages/04-triage/CONTEXT.md` | Merge, verify and rate candidate findings |
| Reporting | `stages/05-report/CONTEXT.md` | Produce the final report in `{{FINDING_FORMAT}}` |
| Knowledge building | `research/CONTEXT.md` | Turn the study of the Juliet suite into files under `knowledge/` |

## Shared Resources

| Resource | Location | Contains |
|----------|----------|----------|
| Formats and protocols | `shared/CONTEXT.md` | Data-flow map format, finding format, subagent protocol |
| SAST knowledge | `knowledge/CONTEXT.md` | Juliet patterns, per-CWE source/sink/sanitiser notes, per-language notes |
| Skills | `skills/CONTEXT.md` | Index of portable skills and the rules every skill follows |
