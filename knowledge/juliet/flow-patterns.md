# Flow Patterns

The vocabulary for the `pattern` field in the data-flow map, distilled from Juliet's
numbered flow variants. Each pattern is a shape a source-to-sink path can hide behind.
A weakness is the same weakness whichever pattern carries it, so hunters judge the sink
and the mapper names the pattern.

Details and tracing rules: `control-flow-patterns.md` and `data-flow-patterns.md`.

## How to use

- Give every flow one primary `pattern`. If a path combines shapes, use the outermost
  that made it hard to trace and list the rest in `notes`, for example
  `"pattern": "cross-file", "notes": ["also via-container (HashMap)"]`.
- A pattern says how the flow travels, never whether it is safe.
- When a path uses a shape not listed here, use `other` and describe it. Those notes feed
  new patterns back into this file.

## Pattern vocabulary

| Pattern id | Juliet variants | One-line description |
|------------|-----------------|----------------------|
| `direct` | 01 | Source and sink in one function, straight line |
| `guarded-by-literal` | 02, 03, 15, 16, 17 | Sink inside `if(1)`, `if(5==5)`, `switch(6)`, `while(1){..break}`, single-pass `for` |
| `guarded-by-constant` | 04, 06, 09, 13 | Guard reads a `const` or `static final` value, possibly in another file |
| `guarded-by-variable` | 05, 07, 10, 14 | Guard reads a mutable static or global that is never changed in practice |
| `guarded-by-call` | 08, 11 | Guard calls a function that always returns the same value |
| `guarded-by-unknown` | 12 | Guard result is not knowable statically. Both branches may run |
| `goto-or-jump` | 18 | Sink reached through `goto`, labelled break or similar jump |
| `flag-in-function` | 21 | Bool flag set by caller decides whether the sink runs |
| `flag-cross-file` | 22 | Same, with the flag and sink in another file |
| `copy` | 31 | Value copied to another local before the sink |
| `alias` | 32, 33 | Two pointers or a reference name the same data |
| `union-or-overlay` | 34 | Written through one union member, read through another |
| `cross-function` | 41, 42, 43 | Passed as argument, returned, or by reference within one file |
| `function-pointer` | 44, 65 | Sink called through a function pointer, delegate or lambda |
| `via-global` | 45, 68 | Stored in a global, static field or class member, read elsewhere |
| `cross-file` | 51 to 54, 61 to 64 | Argument or return crosses 2 to 5 files or classes |
| `via-container` | 66, 67, 72, 73, 74 | Inside an array, struct, class, vector, list or map |
| `via-opaque-type` | 64, 71 | Through `void *` or `Object`, recovered by a cast |
| `via-serialization` | 75 | Written to a byte stream and read back |
| `dynamic-dispatch` | 81, 82 | Sink in a virtual, abstract or interface method |
| `implicit-call` | 83, 84 | Sink in a constructor, destructor or finaliser that runs implicitly |
| `other` | none | Anything else, described in `notes` |

## Patterns real code adds (not in Juliet)

Juliet stops at plain language features. Real targets also hide flows behind these.
Use the id when you see them, and treat them as lower-confidence until traced.

| Pattern id | Description |
|------------|-------------|
| `via-framework` | Routing, dependency injection, annotations, middleware, template binding |
| `via-reflection` | `Class.forName`, `Method.invoke`, `dlsym`, dynamic `eval`-style calls |
| `via-async` | Callbacks, promises, threads, executors, event buses, message queues |
| `via-storage` | Written to a file, database, cache or env var and read back later (second order) |
| `via-config` | Destination or command assembled from config files or build settings |

## Confidence guidance

| Pattern group | Default mapper confidence when fully traced |
|---------------|---------------------------------------------|
| `direct`, `copy`, `cross-function`, `guarded-by-literal` | high |
| `cross-file`, `via-global`, `via-container`, `alias`, `guarded-by-constant` | high if every hop is cited, else medium |
| `function-pointer`, `dynamic-dispatch`, `via-opaque-type`, `guarded-by-call` | medium unless the target set is resolved |
| `via-serialization`, `via-framework`, `via-reflection`, `via-async`, `via-storage` | medium or low, state the assumption |
| `guarded-by-unknown` | report both branches, confidence from the data path alone |

## Why the variants exist

Juliet repeats each flaw behind every variant so that a tool which only matches the
`direct` shape scores poorly. A model reviewer has the same failure mode: it finds the
obvious flaw in one function and misses the one that crosses three files. Before a hunter
says "no flaw", it must have followed each pattern that applies to the code in front of it.
