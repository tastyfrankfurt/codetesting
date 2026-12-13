# Porting Juliet Patterns to Any Language

Juliet covers only C/C++ and Java, but its lessons are language-neutral. This file says
how to carry each lesson to a new language, and how to write a new
`knowledge/languages/<lang>.md`. Load it when the target uses a language that has no
file yet, or when writing one.

## What carries over unchanged

| Juliet lesson | Where it lives | Why it is language-neutral |
|---------------|---------------|----------------------------|
| One weakness, one CWE | `knowledge/juliet/test-case-anatomy.md` | CWE ids do not depend on language |
| Source, sink, sanitiser kinds | `knowledge/juliet/source-sink-kinds.md` | Kinds name operations, not APIs |
| Good and bad pairs | `knowledge/juliet/good-bad-pairs.md` | Every language has safe sources and safe sinks |
| Flow patterns | `knowledge/juliet/flow-patterns.md` | Every language copies, calls, stores and dispatches |
| Family files | `knowledge/cwe/*/` | Written by sink kind with C and Java as examples |

Only the concrete API names change. A language file maps kinds to APIs.

## Flow patterns in other languages

| Pattern id | Python | JS / TS | Go | C# |
|------------|--------|---------|----|----|
| `guarded-by-constant` | module-level `DEBUG = False` | `const FLAG = false`, `process.env.NODE_ENV` | `const debug = false`, build tags | `const bool`, `#if DEBUG` |
| `cross-function` / `cross-file` | imports across modules | `import` / `require` across modules | calls across packages | calls across assemblies |
| `via-global` | module globals, class attributes | module scope, `globalThis`, singletons | package-level `var` | `static` fields |
| `via-container` | `dict`, `list`, `tuple`, dataclass | object, `Array`, `Map`, destructuring | `map`, slice, struct | `Dictionary`, `List`, records |
| `via-opaque-type` | duck typing, `Any` | `any`, `unknown`, JSON objects | `interface{}` / `any` | `object`, `dynamic` |
| `function-pointer` | lambdas, `getattr` callables | callbacks, closures | func values, closures | delegates, lambdas, events |
| `dynamic-dispatch` | method override, protocols | prototype chain, class override | interfaces | virtual, interface, abstract |
| `implicit-call` | `__init__`, `__del__`, decorators, properties, `__getattr__` | getters, setters, `Proxy`, constructors | `init()`, `defer` | constructors, finalisers, `Dispose`, property getters |
| `via-serialization` | `pickle`, `json`, `yaml` | `JSON.parse`, `structuredClone` | `encoding/json`, `gob` | `BinaryFormatter`, `System.Text.Json` |
| `via-async` | `asyncio`, threads, Celery | promises, `await`, event emitters | goroutines, channels | `Task`, `async`, events |
| `via-framework` | Django, Flask, FastAPI routing | Express, Next.js, NestJS decorators | `net/http` handlers, Gin | ASP.NET controllers, DI |
| `via-reflection` | `getattr`, `importlib`, `eval` | `obj[name]`, `eval`, `Function` | `reflect` | `Type.GetType`, `Activator`, `Invoke` |

## Families by language

| Family | Applies to | Notes |
|--------|-----------|-------|
| injection, path-and-files, crypto-and-secrets, external-calls, malicious-code, dead-code | all languages | Same shapes, different APIs |
| web-output | any language that serves HTTP | Template auto-escaping changes the safe shapes |
| numeric | all, harm differs | C: memory harm. Managed: logic, money, allocation size |
| memory-buffers, memory-lifetime | C, C++, and native or unsafe code elsewhere | `ctypes`, N-API, cgo, Rust `unsafe` and FFI, C# `unsafe` blocks, `Span<T>` with `unsafe`, JNI |
| deserialization | all | `pickle`, `yaml.load`, `BinaryFormatter`, Java `readObject`, `node-serialize` |
| info-exposure, resource-and-errors, access-control | all | Error pages, logs, handles and route checks differ only by framework |
| concurrency | all, model differs | Threads (C, C++, Java, C#), goroutines (Go), event loop races across `await` (JS/TS, Python asyncio), signals (C, C++). Safe Rust: logic races only |
| auth-and-secrets | any language that authenticates callers | JWT libraries, session middleware and CSRF defaults differ per framework; the shapes do not |

## Writing a new language file

Use these headings, keep the file at 150 lines or fewer, and split by framework if needed
(for example `python-django.md`).

1. **Scope.** Language versions and frameworks covered.
2. **Sources.** A table from source kind to the APIs and framework accessors.
3. **Sinks.** A table grouped by family: sink kind, APIs, the dangerous argument.
4. **Sanitisers.** Safe APIs and validators per family, and look-alikes that are not.
5. **Flow idioms.** Language features that map to each pattern id, especially the ones a
   reader misses (decorators, `defer`, extension methods, prototype mutation).
6. **Dead and malicious signals.** Entry points that look unused, install hooks,
   dynamic code execution, common obfuscation.
7. **Outbound calls.** HTTP clients, sockets, DNS, cloud SDKs.
8. **Not covered by Juliet.** State plainly which parts are from language docs, not Juliet.

## Rules

- Never invent an API. If unsure a function exists or behaves as described, say so in
  the file and leave it for review.
- Prefer the operation over the library. List the core library first, then the two or
  three most common third-party libraries.
- When a language makes a family impossible (no raw pointers), say so in one line rather
  than leaving the reader to wonder.
