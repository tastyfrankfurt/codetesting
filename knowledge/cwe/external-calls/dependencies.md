# External Calls: Third-party Dependencies

Part of `index.md`. CWE-1104 use of unmaintained third-party components, and old pinned
versions with known vulnerabilities (OWASP "vulnerable and outdated components"). Every
dependency is code the build fetches from the internet, so it belongs to this family.
Without this sweep an old pin is only caught when another hunter happens to read the
code that uses it.

## Sinks

The manifests and lock files, read as text. Never install or resolve them.

| Language | Manifest | Lock file |
|----------|----------|-----------|
| JS/TS | `package.json` (`dependencies`, `devDependencies`) | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| Python | `requirements*.txt`, `pyproject.toml`, `setup.py`, `Pipfile` | `poetry.lock`, `Pipfile.lock` |
| Java | `pom.xml`, `build.gradle(.kts)` | Gradle lockfiles |
| C# | `*.csproj` `PackageReference`, `packages.config` | `packages.lock.json` |
| Go | `go.mod` | `go.sum` |
| Rust | `Cargo.toml` | `Cargo.lock` |
| C/C++ | `conanfile.*`, `vcpkg.json`, vendored folders, CMake `FetchContent` | none standard |

## Sanitisers

| Guard | Notes |
|-------|-------|
| Advisory scan in CI | `npm audit`, `pip-audit`, `osv-scanner`, `dotnet list package --vulnerable`, `govulncheck`, `cargo audit`, Dependabot or Renovate config in the repo |
| Lock file committed | Exact versions and integrity hashes, so the build is reproducible |
| Maintained ranges | Caret or tilde ranges on a maintained major version, updated recently |

## Unsafe Shapes

1. **Old pin on a security-relevant library.** An exact, years-old version of a parser,
   sanitiser, template engine, serializer, crypto or auth library (`handlebars < 4.7.7`,
   `lodash < 4.17.21`, `jackson-databind 2.9.x`, `log4j-core 2.x < 2.17`). Name the version
   and the usage site that makes it reachable.
2. **Abandoned or deprecated package.** A package its authors marked deprecated or
   replaced (`request`, `node-uuid`, `bcrypt-nodejs`, `pycrypto`), still imported.
3. **Mutable source.** Dependency from a git branch, a tarball URL or `latest`. This is
   CWE-829, `download-exec.md` owns it; note it there.
4. **Unused risky dependency.** Declared but never imported: lower severity, but it still
   ships and still runs install scripts.

## Safe Shapes

- goodG2B: the same library on a maintained major version with a committed lock file.
- goodB2G: an advisory scan runs in CI and fails the build on known issues.

## False Positive Traps

- The model's knowledge of advisories is dated and may be wrong. State the version and
  why it is suspect, set confidence `medium` at most, and recommend an advisory scan to
  confirm. Never fetch advisories or the package during the review.
- Dev-only tools (linters, test runners) that never ship are `info` unless they run
  install scripts in CI with secrets present.
- A version range in the manifest may resolve to a fixed version in the lock file. Check
  the lock file before reporting the manifest line.
- Age alone is not a finding. Raise a separate finding only for a package with a known
  issue in code the app calls with user data, and name the call site. Every other old,
  abandoned or unpinned package goes into one `info` row per manifest that lists them.

## Severity guide

Known remote code execution or XSS in a library the app calls with user data: high.
Known issue in a library on no reachable path, or a deprecated package: low. Build-only
tools: info.
