# Data-flow Patterns

Juliet variants 31 to 84 move the same tainted value through ever harder carriers. The
question is always: is the value that reaches the sink still the attacker's value? Load
this when tracing a value across copies, functions, files, containers or dispatch.

## Carriers, in Juliet order

| Variant | C / C++ carrier | Java carrier | Pattern id |
|---------|-----------------|-------------|------------|
| 31 | `dataCopy = data; data = dataCopy;` | same | `copy` |
| 32 | two pointers to one variable | (C only) | `alias` |
| 33 | C++ reference `T &dataRef = data` | (C++ only) | `alias` |
| 34 | union, write one member, read another | (C only) | `union-or-overlay` |
| 41 | `badSink(data)` same file | `badSink(data)` same class | `cross-function` |
| 42 | `data = badSource(data)` | `data = badSource()` | `cross-function` |
| 43 | C++ `badSource(T &data)` | (C++ only) | `cross-function` |
| 44 | `void (*funcPtr)(char *) = badSink` | (C only) | `function-pointer` |
| 45 | static global set, sink reads it | private static field | `via-global` |
| 51 to 54 | argument through 2 to 5 files (`a`..`e`) | through 2 to 5 classes | `cross-file` |
| 61 | return value from other file | return from other class | `cross-file` |
| 62 | C++ reference in other file | (C++ only) | `cross-file` |
| 63 | pointer to data in other file | (C only) | `cross-file` |
| 64 | `void *` in other file, cast back | (C only) | `via-opaque-type` |
| 65 | function pointer to other file | (C only) | `function-pointer` |
| 66 | array element passed to other file | array element to other class | `via-container` |
| 67 | struct field passed to other file | field of a container class | `via-container` |
| 68 | global in other file | public static field in other class | `via-global` |
| 71 | (none) | `Object` reference, cast back | `via-opaque-type` |
| 72, 73, 74 | `std::vector`, `std::list`, `std::map` | `Vector`, `LinkedList`, `HashMap` | `via-container` |
| 75 | (none) | serialised to `ByteArrayOutputStream`, read back | `via-serialization` |
| 81 | virtual method via reference or pointer | abstract method via base reference | `dynamic-dispatch` |
| 82 | virtual method, cross file | (none) | `dynamic-dispatch` |
| 83, 84 | constructor or destructor, stack or heap object | (none) | `implicit-call` |

## Shape of a container case

```cpp
// variant 72, file a: source fills, vector carries
std::vector<char *> dataVector;
data = badSource();                     // recv() into data
dataVector.insert(dataVector.end(), 1, data);
dataVector.insert(dataVector.end(), 1, data);
dataVector.insert(dataVector.end(), 1, data);
badSink(dataVector);                    // file b
// file b: the sink reads one element
char *data = dataVector[2];
execl(SHELL, SHELL, "-c", data, NULL);
```

```java
// variant 75: tainted value survives a serialisation round trip
ObjectOutputStream out = new ObjectOutputStream(bytes);
out.writeObject(data);                         // data from getParameter()
byte[] payload = bytes.toByteArray();
(new CWE89_..._75b()).badSink(payload);        // other class
// 75b: data = (String) new ObjectInputStream(new ByteArrayInputStream(payload)).readObject();
```

## Tracing rules

1. **Taint follows the value, not the name.** Track copies, aliases and reassignments.
   Overwriting with a safe value (`data = "foo"`) kills the taint on that path only.
2. **Arguments and returns are edges.** Build call edges for every hop and cite each
   file and line in `path`. A cross-file flow with an uncited hop is medium confidence.
3. **Containers are tainted as a whole by default.** If any element is tainted, treat a
   read from the container as tainted, unless the index or key is a constant that
   provably holds a safe element.
4. **Casts preserve taint.** `void *`, `Object`, `interface{}`, `any` and generics do not
   clean data. Follow the cast back to the concrete type.
5. **Serialisation preserves taint.** Writing to bytes, JSON, a file, a queue or a
   database and reading back keeps the taint. Mark as `via-serialization` or
   `via-storage`. A deserialising sink may itself be a weakness (CWE-502).
6. **Dispatch fans out.** For a virtual, abstract or interface call, list every
   implementation the receiver can be. If any implementation is an unsafe sink, the flow
   is real for the receivers that reach it. Name them.
7. **Implicit calls count.** Constructors, destructors, finalisers, `__del__`, `Dispose`,
   static initialisers and operator overloads run without a visible call. Look for them
   when an object holding taint goes out of scope.
8. **Function pointers and callbacks need their target set.** Resolve the assignment to
   the pointer or lambda. If it is chosen at runtime, list the candidates.

## Where flows stop being Juliet-shaped

Real code adds frameworks, reflection, async hops and storage between source and sink.
Use the extra ids in `flow-patterns.md` and lower the confidence until each hop is cited.
Per-language idioms that hide these carriers are in `knowledge/languages/`.
