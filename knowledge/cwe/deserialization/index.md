# Deserialization

Family index. Load this file first, then only the sub-files your worklist names. Every
sub-file uses the headings Sinks, Sanitisers, Unsafe Shapes, Safe Shapes, False Positive Traps.

## Scope

Untrusted bytes or documents turned into live program state. Deserialization of
untrusted data in native formats and in polymorphic JSON, YAML and XML (CWE-502),
classes chosen by name from the payload (470, owned by injection), request fields bound
onto objects that should not change (915, mass assignment), XML parsers that resolve
external entities or expand entities without limit (611, 776), and sensitive classes
that can be serialised or cloned (499, 498).

## Sources

Any byte stream an attacker can write: request bodies, cookies, hidden form fields,
`ViewState`, message queues, caches (Redis, Memcached), uploaded files, files in shared
directories, RMI and JMX endpoints, and IPC. `deserialised` in
`knowledge/juliet/source-sink-kinds.md` marks the result as a new source for every
other family. A blob the program signed and verifies before decoding is trusted.

## Sub-files

| Sub-file | CWEs | Sink kinds | Covers |
|----------|------|------------|--------|
| `native.md` | 502 | deserialise | Language-native object formats: pickle, Java serialization, BinaryFormatter, Marshal |
| `polymorphic.md` | 502 | deserialise | JSON, YAML and XML mappers that take a type from the document |
| `binding.md` | 915, 1321 | none | Request fields bound onto models: roles, owners, prices |
| `xml-parsers.md` | 611, 776 | file-path, http-request | External entities and entity expansion |
| `sensitive-classes.md` | 499, 498 | none | Secret-holding classes that serialise or clone |
| `../injection/reflection.md` | 470 | reflection | Class or method chosen by name. Owned by injection |

## Rules across sub-files

- Name the origin of the bytes and who can write them in every finding.
- No gadget chain is needed to report 502. Note which libraries make it worse
  (Commons Collections, Spring, `ysoserial`-style gadget sets, `pickle` itself).
- Verify the order: a signature or MAC check counts only if it runs before decoding.
- Encryption without authentication (AES-CBC with no MAC on a cookie) is not a guard.

## Juliet Cases Studied

Juliet Java covers CWE499_Sensitive_Data_Serializable (a class holding a password that
implements `Serializable` without `transient` or a throwing `writeObject`), CWE498_
Cloneable_Class_Containing_Sensitive_Information (a `Cloneable` class with secret
fields), and CWE470_Unsafe_Reflection (owned by injection). Juliet has no CWE-502, 611,
776 or 915 cases; those shapes come from CWE guidance, OWASP cheat sheets and library
documentation, written in Juliet's bad, goodG2B and goodB2G form. Read as text for
shape only.
