# Rule: Reachability and Outbound Calls

Loaded at step 5. Fills the two lists that three hunters start from: `unreached` for the
dead-code hunter, and `external_calls` for the external-calls and malicious-code hunters.

## Unreached

The seed lists functions whose name appears nowhere except their own definition. That is
a starting list, not a verdict. For each candidate, rule out every way it can be called:

| Mechanism | Check |
|-----------|-------|
| Direct call under another name | Aliases, imports with `as`, re-exports, wrappers |
| By string | Reflection, `getattr`, dispatch tables, URLconf, DI containers, config files |
| As a value | Callbacks, function pointers, event handlers, decorators that register it |
| Implicitly | Constructors, destructors, `__init__`, `init()`, static initialisers, operator overloads, interface methods called through a base type |
| From outside | Public library API, exported symbols, CLI entry points in build files, serverless handlers, test-only helpers (note these, do not flag) |

Keep the node only if none apply, and add the mechanisms you ruled out to the node's
`expr` or a note. If you are unsure, keep it and say why: the dead-code hunter decides.

Also add to `unreached`, with kind `unreachable-branch`:

- Branches behind a guard that resolves false (`if DEBUG:` with `DEBUG = False` never
  written, `if (0)`, `#if 0` blocks, `if False:`). Cite the guard line in `expr`.
- Code after an unconditional `return`, `throw`, `exit` or infinite loop.

A dead branch that holds a dangerous sink is worth a note for the malicious-code hunter:
a constant flipped in one place turns it on.

## External calls

`external_calls` lists every place the code can reach beyond the host, whether or not a
flow reaches it. Start from the seed's `external_calls`, then:

1. Read `index.url_literals` in the seed. For each URL, host or IP literal, find where it
   is used. If it feeds a call, make sure that call is in `external_calls`. If it is only
   documentation, a test fixture or an XML namespace, drop it. Otherwise leave a note.
2. Add calls the signatures miss: cloud SDK clients, gRPC stubs, SMTP, LDAP and JNDI
   lookups, webhooks, analytics and telemetry libraries, DNS lookups, and fetches in
   build or install steps (`curl | sh` in scripts, `postinstall`, `build.rs`).
3. For each call, try to resolve the destination: a constant (cite it in a note), config,
   or input. If input decides any part of the destination, trace a FLOW from that source
   to this node: that is the SSRF shape.
4. If user or secret data is sent in the payload, trace a FLOW from the data's source to
   this node too. Name what is sent in the flow's notes.

A call can be both a sink and an external call. The seed gives it a `snk-` id and an
`ext-` id. Flows may end at either. Point flows that are about the destination or payload
at the `ext-` id so the external-calls hunter finds them.

## Entry point coverage

Before finalising, confirm:

- Every intake entry point is in `entry_points`.
- Every confirmed source is inside a function some entry point reaches, or the gap is in
  `notes`. A source no entry reaches is itself an `unreached` candidate.
