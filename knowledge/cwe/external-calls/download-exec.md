# External Calls: Download and Execute

Part of `index.md`. CWE-494 download without integrity check and 829 inclusion from an
untrusted control sphere. Owned here; the malicious-code family references this file.

## Sinks

| Sink kind | C/C++ | Java | Others |
|-----------|-------|------|--------|
| `download-exec` | fetch then `dlopen`, `LoadLibrary`, `system` | fetch then `URLClassLoader`, `Runtime.exec`, scripting engine `eval` | `eval(requests.get(...).text)`, `curl ... \| sh`, remote `<script src>` without SRI |
| build and install | Makefile, CMake `file(DOWNLOAD)` | Gradle and Maven plugins fetching at build | `setup.py`, npm `preinstall` and `postinstall`, Dockerfile `ADD https://` |

## Sanitisers

| Kind | Required form |
|------|---------------|
| integrity check | Signature or pinned hash verified before code is loaded or run |
| pinned dependencies | Lockfiles with hashes, Subresource Integrity on remote scripts |

## Unsafe Shapes

1. **Download and run.** Fetch a script, jar, library or update with no signature check,
   then execute or load it. Patterns: `cross-function`, `via-storage`.
2. **Calls from build or install steps.** `curl | sh` in scripts, package hooks that
   fetch at build or install time.

## Safe Shapes

- goodB2G: update or plugin download verifies a signature against a pinned key before use.

## False Positive Traps

- Package managers fetching declared, locked dependencies are expected. Report hooks
  that run arbitrary downloaded code, not the package manager itself.
