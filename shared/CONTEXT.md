# Shared Formats

Cross-stage formats. Every stage that writes or reads these artifacts points here.

| File | Contains | Used By |
|------|----------|---------|
| `dataflow-map-format.md` | Shape of the shared source-to-sink map | Stage 02 writes, Stages 03 and 04 read |
| `finding-format.md` | Shape of a candidate or verified finding, severity and confidence scales | Stages 03, 04, 05 |
| `subagent-protocol.md` | How a lead agent briefs, runs and collects hunter subagents | Stage 03 |
| `hunter-agent.md` | The hunter subagent definition; source for every harness adapter (`tools/sync_adapters.py`) | Stage 03 |
