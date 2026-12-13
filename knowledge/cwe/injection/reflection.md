# Injection: Reflection by Name

Part of `index.md`. CWE-470 use of externally controlled input to select classes or code.
Owned here; the deserialization family references this file when the class name comes
from a serialized payload.

## Sinks

| Sink kind | C/C++ | Java | Others |
|-----------|-------|------|--------|
| `reflection` | `dlsym` by name | `Class.forName(data).newInstance()`, `Method.invoke` by name | Python `getattr(obj, data)`, `importlib.import_module(data)`; JS `obj[data]()`; C# `Type.GetType(data)` |

## Sanitisers

| Kind | Notes |
|------|-------|
| `allowlist` | Fixed map from an id to a class or function |
| prefix plus allowlist | Name checked against a fixed set after normalising. A prefix check alone is weak |

## Unsafe Shapes

1. **Class by input.** `Class.forName(request.getParameter("type"))`. Patterns: all.
2. **Dispatch by input.** `getattr(handlers, action)()` where `handlers` exposes more
   than the intended actions (dunder methods, imported modules).

## Safe Shapes

- goodG2B: a literal class name.
- goodB2G: `Class.forName` against a fixed map of allowed class names.

## False Positive Traps

- Dispatch tables whose keys are fixed and whose lookup fails closed are goodB2G.
- Dependency injection containers resolving types from trusted config are goodG2B.
